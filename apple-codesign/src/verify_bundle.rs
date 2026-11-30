// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Strict verification of signed Mach-O files and application bundles.
//!
//! This is the verification that [crate::verify] explicitly does not do. It
//! is meant to approximate `codesign --verify --deep --strict -R=<requirement>`
//! closely enough to make an accept/reject decision on downloaded software,
//! and it fails closed: anything it does not understand is reported as an
//! error rather than ignored.
//!
//! What is verified, per Mach-O slice:
//!
//! * The CMS signature verifies and is bound to the primary code directory
//!   (message digest over the raw CodeDirectory blob), and every code
//!   directory present (including alternates) is listed in the signed
//!   `cdhashes` attribute, so none can be swapped without invalidating the
//!   signature.
//! * The signing certificate chains to a built-in Apple root CA, every
//!   certificate is valid at the evaluation time, and the leaf may sign code.
//! * Code page digests and special slot digests (reusing [crate::verify]).
//!
//! Per bundle (`.app`, `.framework`, `.xpc`, ...):
//!
//! * The `Info.plist` and `_CodeSignature/CodeResources` slots of the main
//!   executable match the files on disk.
//! * Every file sealed by `CodeResources` exists and matches its digest, every
//!   file present is either sealed or excluded by the bundle's own rules
//!   (so added files are detected), and nested code (bundles and Mach-O files)
//!   is verified recursively and must match the cdhash recorded by the parent.
//!
//! Optionally a code requirement (the textual language used by
//! `codesign -R`) is evaluated against the verified identity. Only a documented
//! subset of the language is supported; anything else is an error.
//!
//! Not verified: revocation, notarization tickets, Gatekeeper policy,
//! trusted timestamps (certificates must be valid at the evaluation time; use
//! `at` to evaluate at another instant).

use {
    crate::{
        certificate::{AppleCertificate, ExtendedKeyUsagePurpose},
        embedded_signature::{CodeSigningSlot, EmbeddedSignature},
        macho::{MachFile, MachOBinary},
        verify::verify_macho_data,
    },
    chrono::{DateTime, Utc},
    cryptographic_message_syntax::{SignedData, SignerInfo},
    regex::Regex,
    serde::Serialize,
    sha2::{Digest as _, Sha256},
    std::{
        collections::{BTreeMap, BTreeSet},
        path::{Path, PathBuf},
    },
    x509_certificate::CapturedX509Certificate,
};

/// OID of the signed attribute holding the `cdhashes` plist.
const CDHASHES_PLIST_OID: &str = "1.2.840.113635.100.9.1";

const MAX_DEPTH: usize = 12;

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub severity: &'static str,
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Identity {
    pub path: String,
    pub identifier: String,
    pub team_id: Option<String>,
    /// Hex of each code directory's cdhash, truncated to 20 bytes.
    pub cdhashes: Vec<String>,
    /// Common names of the verified certificate chain, leaf first.
    pub chain: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    /// "pkg", "bundle" or "macho".
    pub kind: &'static str,
    pub path: String,
    pub identity: Option<Identity>,
    pub requirement: Option<String>,
    pub requirement_satisfied: Option<bool>,
    pub files_hashed: usize,
    pub nested_code_verified: usize,
    pub findings: Vec<Finding>,
    /// True when there are no error-severity findings and any requirement is satisfied.
    pub ok: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Requirement text to evaluate against the top-level code.
    pub requirement: Option<String>,
    /// Evaluate certificate validity at this time instead of now.
    pub at: Option<DateTime<Utc>>,
    /// Treat missing Info.plist binding etc. as errors (default true in CLI).
    pub strict: bool,
}

/// A verified signature on one Mach-O slice.
#[derive(Clone)]
struct Signed {
    identity: Identity,
    chain: Vec<CapturedX509Certificate>,
    cdhashes: Vec<Vec<u8>>,
}

struct Ctx<'a> {
    opts: &'a Options,
    now: DateTime<Utc>,
    findings: Vec<Finding>,
    files_hashed: usize,
    nested: usize,
    visiting: BTreeSet<PathBuf>,
}

impl Ctx<'_> {
    fn err(&mut self, path: impl ToString, message: impl ToString) {
        self.findings.push(Finding {
            severity: "error",
            path: path.to_string(),
            message: message.to_string(),
        });
    }

    fn warn(&mut self, path: impl ToString, message: impl ToString) {
        self.findings.push(Finding {
            severity: "warning",
            path: path.to_string(),
            message: message.to_string(),
        });
    }
}

/// Verify a Mach-O file or bundle directory.
pub fn verify_path(path: &Path, opts: &Options) -> Report {
    if crate::reader::path_is_xar(path).unwrap_or(false) {
        return crate::verify_pkg::verify_pkg(path, opts);
    }

    let mut ctx = Ctx {
        opts,
        now: opts.at.unwrap_or_else(Utc::now),
        findings: vec![],
        files_hashed: 0,
        nested: 0,
        visiting: BTreeSet::new(),
    };

    let signed = if path.is_dir() {
        verify_bundle(&mut ctx, path, 0)
    } else if looks_like_pkg_name(path) {
        // A file named *.pkg that is not a xar archive is not an installer; saying so beats a Mach-O parse
        // error. Typically a vendor URL that now serves an HTML page (e.g. a 404 or a login page) with status 200.
        let mut head = [0u8; 32];
        let n = std::fs::File::open(path).and_then(|mut f| std::io::Read::read(&mut f, &mut head)).unwrap_or(0);
        let text = String::from_utf8_lossy(&head[..n]).to_lowercase();
        let hint = if text.contains("<!doctype html") || text.contains("<html") { " (the file is an HTML page, not a package: the download URL probably no longer serves the installer)" } else { "" };
        ctx.err(path.display(), format!("not a flat installer package (no 'xar!' header){hint}"));
        None
    } else {
        verify_macho_file(&mut ctx, path, None)
    };

    let mut requirement_satisfied = None;
    if let (Some(req), Some(signed)) = (&opts.requirement, &signed) {
        let info = bundle_info_plist(path);
        match crate::verify_bundle::requirement::evaluate(req, &signed.identity.identifier, &signed.chain, info.as_ref()) {
            Ok(v) => {
                requirement_satisfied = Some(v);
                if !v {
                    ctx.err(path.display(), "code does not satisfy the requirement");
                }
            }
            Err(e) => {
                requirement_satisfied = Some(false);
                ctx.err(path.display(), format!("requirement not evaluated: {e}"));
            }
        }
    } else if opts.requirement.is_some() {
        requirement_satisfied = Some(false);
    }

    let ok = signed.is_some() && !ctx.findings.iter().any(|f| f.severity == "error");

    Report {
        kind: if path.is_dir() { "bundle" } else { "macho" },
        path: path.display().to_string(),
        identity: signed.map(|s| s.identity),
        requirement: opts.requirement.clone(),
        requirement_satisfied,
        files_hashed: ctx.files_hashed,
        nested_code_verified: ctx.nested,
        findings: ctx.findings,
        ok,
    }
}

fn looks_like_pkg_name(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("pkg") || e.eq_ignore_ascii_case("mpkg")).unwrap_or(false)
}

fn bundle_info_plist(path: &Path) -> Option<plist::Dictionary> {
    let layout = resolve_layout(path).ok()?;
    plist::Value::from_file(&layout.info_plist)
        .ok()?
        .into_dictionary()
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

/// Optional bytes of the files that special slots bind to.
struct ExternalSlots {
    info_plist: Option<Vec<u8>>,
    code_resources: Option<Vec<u8>>,
}

fn verify_macho_file(ctx: &mut Ctx, path: &Path, external: Option<&ExternalSlots>) -> Option<Signed> {
    let display = path.display().to_string();
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            ctx.err(&display, format!("cannot read: {e}"));
            return None;
        }
    };
    ctx.files_hashed += 1;

    // Reuse the structural checks (code page digests, slot digests, CMS signer
    // signature, linkedit layout).
    for problem in verify_macho_data(&data) {
        let text = problem.to_string();
        let sev_warn = text.contains("insecure digest algorithm") || text.contains("insecure signature algorithm");
        if sev_warn {
            ctx.warn(&display, text);
        } else {
            ctx.err(&display, text);
        }
    }

    let mach = match MachFile::parse(&data) {
        Ok(m) => m,
        Err(e) => {
            ctx.err(&display, format!("not a Mach-O: {e}"));
            return None;
        }
    };

    let mut first: Option<Signed> = None;
    let mut all_hashes: Vec<Vec<u8>> = vec![];
    for macho in mach.iter_macho() {
        match verify_slice(ctx, macho, &display, external) {
            Some(s) => {
                all_hashes.extend(s.cdhashes.iter().cloned());
                if let Some(f) = &first {
                    if f.identity.identifier != s.identity.identifier {
                        ctx.err(&display, "slices of a universal binary have different identifiers");
                    }
                } else {
                    first = Some(s);
                }
            }
            None => {
                // verify_slice already recorded why.
            }
        }
    }

    first.map(|mut s| {
        s.cdhashes = all_hashes;
        s.identity.cdhashes = s.cdhashes.iter().map(hex::encode).collect();
        s
    })
}

fn verify_slice(
    ctx: &mut Ctx,
    macho: &MachOBinary,
    display: &str,
    external: Option<&ExternalSlots>,
) -> Option<Signed> {
    let sig: EmbeddedSignature = match macho.code_signature() {
        Ok(Some(s)) => s,
        Ok(None) => {
            ctx.err(display, "code object is not signed");
            return None;
        }
        Err(e) => {
            ctx.err(display, format!("cannot parse code signature: {e}"));
            return None;
        }
    };

    verify_signature(ctx, &sig, display, external)
}

/// Verify a parsed signature superblob: code directories, the CMS signature, the chain and the special slots.
fn verify_signature(
    ctx: &mut Ctx,
    sig: &EmbeddedSignature,
    display: &str,
    external: Option<&ExternalSlots>,
) -> Option<Signed> {
    let cds = match sig.all_code_directories() {
        Ok(c) if !c.is_empty() => c,
        _ => {
            ctx.err(display, "no code directory");
            return None;
        }
    };

    // cdhash of each code directory: digest of the raw blob, truncated to 20.
    let mut cdhashes = vec![];
    for (slot, cd) in &cds {
        let entry = match sig.find_slot(*slot) {
            Some(e) => e,
            None => {
                ctx.err(display, "code directory slot vanished");
                return None;
            }
        };
        match entry.digest_with(cd.digest_type) {
            Ok(mut d) => {
                d.truncate(20);
                cdhashes.push(d);
            }
            Err(e) => {
                ctx.err(display, format!("cannot hash code directory: {e}"));
                return None;
            }
        }
    }

    // ---- CMS signature bound to the code directories ----
    let cms = match sig.signature_data() {
        Ok(Some(d)) => d,
        _ => {
            ctx.err(display, "no cryptographic signature (ad-hoc or unsigned)");
            return None;
        }
    };
    let signed_data = match SignedData::parse_ber(cms) {
        Ok(s) => s,
        Err(e) => {
            ctx.err(display, format!("cannot parse CMS signature: {e}"));
            return None;
        }
    };
    let signers: Vec<&SignerInfo> = signed_data.signers().collect();
    if signers.len() != 1 {
        ctx.err(display, format!("expected exactly one CMS signer, found {}", signers.len()));
        return None;
    }
    let signer = signers[0];

    let primary_entry = sig.find_slot(CodeSigningSlot::CodeDirectory)?;
    if let Err(e) = signer.verify_signature_with_signed_data(&signed_data) {
        ctx.err(display, format!("CMS signature does not verify: {e}"));
        return None;
    }
    if let Err(e) = signer.verify_message_digest_with_content(primary_entry.data) {
        ctx.err(display, format!("CMS signature is not bound to the code directory: {e}"));
        return None;
    }

    // Every code directory must be covered by the signed cdhashes attribute.
    match signed_cdhashes(signer) {
        Some(listed) => {
            for (i, h) in cdhashes.iter().enumerate() {
                if !listed.contains(h) {
                    ctx.err(display, format!("code directory #{i} (cdhash {}) is not covered by the signature", hex::encode(h)));
                    return None;
                }
            }
            // The signature also commits to a set of code directories; one that was stripped (typically the
            // SHA-256 one, leaving only a SHA-1 directory) means the signature is being downgraded.
            for l in &listed {
                if !cdhashes.contains(l) {
                    ctx.err(display, format!("signature covers a code directory (cdhash {}) that is missing", hex::encode(l)));
                    return None;
                }
            }
        }
        None => {
            if cds.len() > 1 {
                ctx.err(display, "signature has no cdhashes attribute but several code directories exist");
                return None;
            }
        }
    }

    // ---- certificate chain ----
    let chain = match crate::trust::build_chain(&signed_data, signer) {
        Ok(c) => c,
        Err(e) => {
            ctx.err(display, format!("certificate chain: {e}"));
            return None;
        }
    };
    match crate::trust::check_validity_with_timestamp(&chain, signer, ctx.now, ctx.opts.at.is_some()) {
        Ok(Some(note)) => ctx.warn(display, note),
        Ok(None) => {}
        Err(e) => {
            ctx.err(display, e);
            return None;
        }
    }
    if !chain[0]
        .apple_extended_key_usage_purposes()
        .contains(&ExtendedKeyUsagePurpose::CodeSigning)
    {
        ctx.err(display, "signing certificate is not valid for code signing");
        return None;
    }

    // ---- special slots bound to files outside the Mach-O ----
    if let Some(ext) = external {
        for (_slot, cd) in &cds {
            let dt = cd.digest_type;
            for (slot, bytes, name) in [
                (CodeSigningSlot::Info, &ext.info_plist, "Info.plist"),
                (CodeSigningSlot::ResourceDir, &ext.code_resources, "CodeResources"),
            ] {
                let recorded = cd.slot_digests().get(&slot).map(|d| d.to_vec());
                let null = |v: &Vec<u8>| v.iter().all(|b| *b == 0);
                match (bytes, recorded) {
                    (Some(b), Some(rec)) if !null(&rec) => match dt.digest_data(b) {
                        Ok(actual) if actual == rec => {}
                        Ok(_) => ctx.err(display, format!("{name} does not match the digest in the signature")),
                        Err(e) => ctx.err(display, format!("cannot hash {name}: {e}")),
                    },
                    (Some(_), _) => {
                        let m = format!("{name} exists but is not bound by the signature");
                        if ctx.opts.strict {
                            ctx.err(display, m);
                        } else {
                            ctx.warn(display, m);
                        }
                    }
                    (None, Some(rec)) if !null(&rec) => {
                        ctx.err(display, format!("signature records a {name} digest but the file is missing"));
                    }
                    (None, _) => {}
                }
            }
        }
    }

    let identity = Identity {
        path: display.to_string(),
        identifier: cds[0].1.ident.to_string(),
        team_id: cds[0].1.team_name.as_ref().map(|t| t.to_string()).or_else(|| chain[0].apple_team_id()),
        cdhashes: cdhashes.iter().map(hex::encode).collect(),
        chain: crate::trust::names(&chain),
    };

    Some(Signed {
        identity,
        chain,
        cdhashes,
    })
}

// ---------------------------------------------------------------------------
// Resource-only bundles: the signature is stored as separate files in _CodeSignature/
// ---------------------------------------------------------------------------

const MAX_SIG_FILE: u64 = 16 * 1024 * 1024;

fn read_sig_file(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, String> {
    let p = dir.join(name);
    match std::fs::metadata(&p) {
        Ok(m) if m.is_file() && m.len() <= MAX_SIG_FILE => std::fs::read(&p).map(Some).map_err(|e| format!("{name}: {e}")),
        Ok(_) => Err(format!("{name}: not a regular file or too large")),
        Err(_) => Ok(None),
    }
}

fn blob_magic(b: &[u8]) -> Option<u32> {
    let head: [u8; 4] = b.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(head))
}

/// Assemble the files of `_CodeSignature/` into one signature superblob so the normal verifier can read them.
/// Files are classified by content (code directory / requirements / CMS), not by their (misleading) names.
fn assemble_detached(sigdir: &Path) -> Result<Vec<u8>, String> {
    const CD: u32 = 0xfade0c02;
    const REQS: u32 = 0xfade0c01;
    let mut parts: Vec<(u32, Vec<u8>)> = vec![];
    let primary = read_sig_file(sigdir, "CodeDirectory")?.ok_or("missing _CodeSignature/CodeDirectory")?;
    if blob_magic(&primary) != Some(CD) {
        return Err("_CodeSignature/CodeDirectory is not a code directory".into());
    }
    parts.push((0, primary));
    let mut alt = 0u32;
    for name in std::iter::once("CodeRequirements".to_string()).chain((1..=8).map(|n| format!("CodeRequirements-{n}"))) {
        let Some(b) = read_sig_file(sigdir, &name)? else { continue };
        match blob_magic(&b) {
            Some(REQS) => {
                if parts.iter().any(|(t, _)| *t == 2) {
                    return Err("several requirement sets in _CodeSignature".into());
                }
                parts.push((2, b));
            }
            Some(CD) => {
                parts.push((0x1000 + alt, b));
                alt += 1;
            }
            _ => return Err(format!("_CodeSignature/{name}: unexpected content")),
        }
    }
    for (_, b) in &parts {
        let len = b.get(4..8).map(|x| u32::from_be_bytes(x.try_into().unwrap()) as usize);
        if len != Some(b.len()) {
            return Err("signature blob length does not match its file size".into());
        }
    }
    let cms = read_sig_file(sigdir, "CodeSignature")?.ok_or("missing _CodeSignature/CodeSignature (unsigned or ad-hoc)")?;
    let mut wrapped = Vec::with_capacity(cms.len() + 8);
    wrapped.extend_from_slice(&0xfade0b01u32.to_be_bytes());
    wrapped.extend_from_slice(&((cms.len() + 8) as u32).to_be_bytes());
    wrapped.extend_from_slice(&cms);
    parts.push((0x10000, wrapped));

    let header = 12 + 8 * parts.len();
    let total = header + parts.iter().map(|(_, b)| b.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&0xfade0cc0u32.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    let mut off = header;
    for (t, b) in &parts {
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&(off as u32).to_be_bytes());
        off += b.len();
    }
    for (_, b) in &parts {
        out.extend_from_slice(b);
    }
    Ok(out)
}

fn verify_detached(ctx: &mut Ctx, sigdir: &Path, display: &str, external: &ExternalSlots) -> Option<Signed> {
    let bytes = match assemble_detached(sigdir) {
        Ok(b) => b,
        Err(e) => {
            ctx.err(display, e);
            return None;
        }
    };
    let sig = match EmbeddedSignature::from_bytes(&bytes) {
        Ok(s) => s,
        Err(e) => {
            ctx.err(display, format!("cannot parse code signature: {e}"));
            return None;
        }
    };
    // With no executable, Apple's codesign treats Info.plist as the "code": the code limit is its size and the code
    // slots are the digests of its pages (a raw page size of 0, decoded as 1, means one page).
    let Some(info) = external.info_plist.as_deref() else {
        ctx.err(display, "bundle has no Info.plist to bind the signature to");
        return None;
    };
    if let Ok(cds) = sig.all_code_directories() {
        for (_slot, cd) in &cds {
            let page = if cd.page_size <= 1 { info.len().max(1) } else { cd.page_size as usize };
            let expected: Vec<&[u8]> = if info.is_empty() { vec![] } else { info.chunks(page).collect() };
            let ok = cd.code_limit as usize == info.len()
                && cd.code_digests.len() == expected.len()
                && expected.iter().zip(cd.code_digests.iter()).all(|(chunk, d)| {
                    cd.digest_type.digest_data(chunk).map(|h| h == d.to_vec()).unwrap_or(false)
                });
            if !ok {
                ctx.err(display, "Info.plist does not match the code digests in the signature");
                return None;
            }
            // The requirements blob is bound by a special slot
            if let (Some(rec), Some(entry)) = (
                cd.slot_digests().get(&CodeSigningSlot::RequirementSet),
                sig.find_slot(CodeSigningSlot::RequirementSet),
            ) {
                if !rec.is_null() && entry.digest_with(cd.digest_type).ok() != Some(rec.to_vec()) {
                    ctx.err(display, "requirements do not match the digest in the signature");
                    return None;
                }
            }
        }
    }
    verify_signature(ctx, &sig, display, Some(external))
}

/// Extract `cdhashes` from the signed attribute plist, if present.
fn signed_cdhashes(signer: &SignerInfo) -> Option<Vec<Vec<u8>>> {
    let attrs = signer.signed_attributes()?;
    for attr in attrs.attributes().iter() {
        if attr.typ.to_string() != CDHASHES_PLIST_OID {
            continue;
        }
        for value in &attr.values {
            let captured = value.clone();
            let octets = bcder::decode::Constructed::decode(captured.as_slice(), bcder::Mode::Der, |cons| {
                bcder::OctetString::take_from(cons)
            })
            .ok()?;
            let bytes = octets.into_bytes();
            let v = plist::Value::from_reader_xml(&bytes[..]).ok()?;
            let dict = v.into_dictionary()?;
            let arr = dict.get("cdhashes")?.as_array()?;
            return Some(
                arr.iter()
                    .filter_map(|v| v.as_data().map(|d| d.to_vec()))
                    .collect(),
            );
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

struct Layout {
    content_root: PathBuf,
    info_plist: PathBuf,
    /// None for a resource-only bundle (no executable); its signature then lives in _CodeSignature/.
    main_exec: Option<PathBuf>,
    code_resources: PathBuf,
}

fn resolve_layout(dir: &Path) -> Result<Layout, String> {
    let canon_root = std::fs::canonicalize(dir).map_err(|e| e.to_string())?;
    let mut base = canon_root.clone();
    if dir.join("Versions").is_dir() && !dir.join("Contents").is_dir() {
        let cur = std::fs::canonicalize(dir.join("Versions/Current"))
            .map_err(|e| format!("framework without Versions/Current: {e}"))?;
        if !cur.starts_with(&canon_root) {
            return Err("Versions/Current points outside the bundle".into());
        }
        base = cur;
    }
    let (content_root, info_plist) = if base.join("Contents/Info.plist").is_file() {
        (base.join("Contents"), base.join("Contents/Info.plist"))
    } else if base.join("Resources/Info.plist").is_file() {
        (base.clone(), base.join("Resources/Info.plist"))
    } else if base.join("Info.plist").is_file() {
        (base.clone(), base.join("Info.plist"))
    } else {
        return Err("no Info.plist; not a bundle".into());
    };
    let info = plist::Value::from_file(&info_plist)
        .map_err(|e| format!("Info.plist: {e}"))?
        .into_dictionary()
        .ok_or("Info.plist is not a dictionary")?;
    // Without CFBundleExecutable (or when it names a missing file) fall back to the bundle's own name.
    let stem = dir
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or("cannot derive executable name")?;
    let mut names: Vec<String> = vec![];
    if let Some(n) = info.get("CFBundleExecutable").and_then(|v| v.as_string()) {
        if n.contains('/') || n.contains("..") {
            return Err("suspicious CFBundleExecutable".into());
        }
        names.push(n.to_string());
    }
    names.push(stem);
    let main_exec = names
        .iter()
        .flat_map(|n| [content_root.join("MacOS").join(n), content_root.join(n)])
        .find(|p| p.is_file());
    // A bundle may legitimately have no executable (plug-ins made of resources). That is accepted only when
    // Info.plist does not name one and the detached signature files are present; a bundle whose named executable
    // went missing is an error, so deleting the executable cannot turn a bundle into an "unsigned-code" one.
    let main_exec = match main_exec {
        Some(p) => Some(p),
        None if !info.contains_key("CFBundleExecutable")
            && content_root.join("_CodeSignature/CodeDirectory").is_file() =>
        {
            None
        }
        None => return Err(format!("main executable not found (tried {})", names.join(", "))),
    };
    let code_resources = content_root.join("_CodeSignature/CodeResources");
    Ok(Layout {
        content_root,
        info_plist,
        main_exec,
        code_resources,
    })
}

#[derive(Clone, Debug, Default)]
struct Seal {
    hash: Option<Vec<u8>>,
    hash2: Option<Vec<u8>>,
    cdhash: Option<Vec<u8>>,
    symlink: Option<String>,
    optional: bool,
}

struct Rule {
    re: Regex,
    omit: bool,
    nested: bool,
    weight: f64,
}

struct Resources {
    seals: BTreeMap<String, Seal>,
    rules: Vec<Rule>,
}

impl Resources {
    fn parse(xml: &[u8]) -> Result<Self, String> {
        let root = plist::Value::from_reader_xml(xml)
            .map_err(|e| format!("CodeResources: {e}"))?
            .into_dictionary()
            .ok_or("CodeResources is not a dictionary")?;

        // Prefer the v2 sections; fall back to v1 only if v2 is absent.
        let (files_key, rules_key) = if root.contains_key("files2") {
            ("files2", "rules2")
        } else {
            ("files", "rules")
        };

        let mut seals = BTreeMap::new();
        if let Some(files) = root.get(files_key).and_then(|v| v.as_dictionary()) {
            for (k, v) in files {
                let mut seal = Seal::default();
                match v {
                    plist::Value::Data(d) => seal.hash = Some(d.clone()),
                    plist::Value::Dictionary(d) => {
                        for (name, val) in d {
                            match name.as_str() {
                                "hash" => seal.hash = val.as_data().map(|d| d.to_vec()),
                                "hash2" => seal.hash2 = val.as_data().map(|d| d.to_vec()),
                                "cdhash" => seal.cdhash = val.as_data().map(|d| d.to_vec()),
                                "symlink" => seal.symlink = val.as_string().map(|s| s.to_string()),
                                "optional" => seal.optional = val.as_boolean().unwrap_or(false),
                                "requirement" => {}
                                other => return Err(format!("unknown seal key '{other}' for {k}")),
                            }
                        }
                    }
                    _ => return Err(format!("unexpected seal value for {k}")),
                }
                seals.insert(k.clone(), seal);
            }
        }

        let mut rules = vec![];
        if let Some(r) = root.get(rules_key).and_then(|v| v.as_dictionary()) {
            for (pattern, v) in r {
                let (mut omit, mut nested, mut weight) = (false, false, 1.0);
                match v {
                    plist::Value::Boolean(_) => {}
                    plist::Value::Dictionary(d) => {
                        for (name, val) in d {
                            match name.as_str() {
                                "omit" => omit = val.as_boolean().unwrap_or(false),
                                "nested" => nested = val.as_boolean().unwrap_or(false),
                                "optional" => {}
                                "weight" => {
                                    weight = val
                                        .as_real()
                                        .or_else(|| val.as_signed_integer().map(|i| i as f64))
                                        .unwrap_or(1.0)
                                }
                                other => return Err(format!("unknown rule key '{other}'")),
                            }
                        }
                    }
                    _ => return Err(format!("unexpected rule value for {pattern}")),
                }
                let re = Regex::new(pattern).map_err(|e| format!("bad rule regex {pattern}: {e}"))?;
                rules.push(Rule { re, omit, nested, weight });
            }
        }
        Ok(Self { seals, rules })
    }

    /// The winning rule for a path, if any matched.
    fn rule_for(&self, rel: &str) -> Option<&Rule> {
        self.rules
            .iter()
            .filter(|r| r.re.is_match(rel))
            .max_by(|a, b| a.weight.partial_cmp(&b.weight).unwrap_or(std::cmp::Ordering::Equal))
    }
}

fn digest_sha1(data: &[u8]) -> Vec<u8> {
    crate::cryptography::DigestType::Sha1.digest_data(data).unwrap_or_default()
}

fn digest_sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn verify_bundle(ctx: &mut Ctx, dir: &Path, depth: usize) -> Option<Signed> {
    let display = dir.display().to_string();
    if depth > MAX_DEPTH {
        ctx.err(&display, "bundles nested too deeply");
        return None;
    }
    let canon = match std::fs::canonicalize(dir) {
        Ok(c) => c,
        Err(e) => {
            ctx.err(&display, format!("cannot resolve: {e}"));
            return None;
        }
    };
    if !ctx.visiting.insert(canon.clone()) {
        ctx.err(&display, "bundle nesting loop");
        return None;
    }
    let result = verify_bundle_inner(ctx, dir, &display, depth);
    ctx.visiting.remove(&canon);
    result
}

fn verify_bundle_inner(ctx: &mut Ctx, dir: &Path, display: &str, depth: usize) -> Option<Signed> {
    let layout = match resolve_layout(dir) {
        Ok(l) => l,
        Err(e) => {
            ctx.err(display, e);
            return None;
        }
    };

    let info_bytes = std::fs::read(&layout.info_plist).ok();
    let cr_bytes = std::fs::read(&layout.code_resources).ok();
    let external = ExternalSlots {
        info_plist: info_bytes,
        code_resources: cr_bytes.clone(),
    };

    let signed = match &layout.main_exec {
        Some(exe) => verify_macho_file(ctx, exe, Some(&external)),
        None => verify_detached(ctx, &layout.content_root.join("_CodeSignature"), display, &external),
    };

    let resources = match &cr_bytes {
        Some(b) => match Resources::parse(b) {
            Ok(r) => Some(r),
            Err(e) => {
                ctx.err(display, e);
                None
            }
        },
        None => None,
    };

    if let Some(res) = &resources {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        walk(ctx, &layout, res, "", &layout.content_root.clone(), &mut seen, depth);
        for (k, seal) in &res.seals {
            if !seen.contains(k) && !seal.optional {
                ctx.err(format!("{display}/{k}"), "sealed resource is missing");
            }
        }
    } else if cr_bytes.is_none() {
        // No resource seal. Anything beyond the executable is unprotected; the
        // signature slot check above flags a recorded-but-missing seal.
        ctx.warn(display, "bundle has no CodeResources: its resources are not sealed");
    }

    signed
}

fn walk(
    ctx: &mut Ctx,
    layout: &Layout,
    res: &Resources,
    rel_dir: &str,
    abs_dir: &Path,
    seen: &mut BTreeSet<String>,
    depth: usize,
) {
    let mut entries: Vec<_> = match std::fs::read_dir(abs_dir) {
        Ok(r) => r.filter_map(|e| e.ok()).collect(),
        Err(e) => {
            ctx.err(abs_dir.display(), format!("cannot list directory: {e}"));
            return;
        }
    };
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if rel_dir.is_empty() { name.clone() } else { format!("{rel_dir}/{name}") };
        let abs = entry.path();

        // The seal itself, and the stapled notarization ticket, are not sealed.
        if rel == "_CodeSignature" || rel == "CodeResources" {
            continue;
        }
        // The main executable and Info.plist are bound by the executable's special slots, not CodeResources.
        if layout.main_exec.as_deref() == Some(abs.as_path()) || abs == layout.info_plist {
            seen.insert(rel.clone()); // older signatures also list them in CodeResources
            continue;
        }

        let md = match std::fs::symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) => {
                ctx.err(abs.display(), format!("cannot stat: {e}"));
                continue;
            }
        };

        if md.file_type().is_dir() {
            if let Some(seal) = res.seals.get(&rel) {
                if seal.cdhash.is_some() {
                    seen.insert(rel.clone());
                    check_seal(ctx, res, &rel, &abs, seal, depth);
                    continue;
                }
            }
            walk(ctx, layout, res, &rel, &abs, seen, depth);
            continue;
        }

        let rule = res.rule_for(&rel);
        if rule.map(|r| r.omit).unwrap_or(false) {
            continue;
        }

        match res.seals.get(&rel) {
            None => {
                let nested = rule.map(|r| r.nested).unwrap_or(false);
                ctx.err(
                    abs.display(),
                    if nested {
                        "nested code is not sealed"
                    } else {
                        "file is not sealed by the signature (added after signing?)"
                    },
                );
            }
            Some(seal) => {
                seen.insert(rel.clone());
                check_seal(ctx, res, &rel, &abs, seal, depth);
            }
        }
    }
}

fn looks_like_macho(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    match std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic)) {
        Ok(()) => matches!(
            u32::from_be_bytes(magic),
            0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe | 0xcafe_bab0 | 0xbeba_feca | 0xb0ba_feca
        ),
        Err(_) => false,
    }
}

fn check_seal(ctx: &mut Ctx, _res: &Resources, _rel: &str, abs: &Path, seal: &Seal, depth: usize) {
    let display = abs.display().to_string();
    let md = match std::fs::symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) => {
            ctx.err(&display, format!("cannot stat: {e}"));
            return;
        }
    };

    if let Some(target) = &seal.symlink {
        if !md.file_type().is_symlink() {
            ctx.err(&display, "sealed as a symlink but is not one");
        } else if std::fs::read_link(abs).map(|t| t.to_string_lossy() != target.as_str()).unwrap_or(true) {
            ctx.err(&display, "symlink target changed");
        }
        return;
    }
    if md.file_type().is_symlink() {
        ctx.err(&display, "is a symlink but was sealed as a regular file or code");
        return;
    }

    if let Some(cdhash) = &seal.cdhash {
        ctx.nested += 1;
        let nested = if md.is_dir() {
            verify_bundle(ctx, abs, depth + 1)
        } else if !looks_like_macho(abs) {
            // codesign signs non-Mach-O files in code locations (scripts, headers, Lua bytecode, ...) as "generic
            // code" and keeps the signature in extended attributes (com.apple.cs.*), which neither a DMG extraction
            // nor this verifier carries. Fail closed with a precise reason rather than a parse error.
            ctx.err(
                &display,
                "sealed as generic code whose signature is stored in extended attributes (com.apple.cs.*); \
                 verifying that is not supported",
            );
            return;
        } else {
            verify_macho_file(ctx, abs, None)
        };
        match nested {
            Some(s) => {
                let n = cdhash.len().min(20);
                if !s.cdhashes.iter().any(|h| h.len() >= n && h[..n] == cdhash[..n]) {
                    ctx.err(&display, "nested code's cdhash does not match the one sealed by its parent");
                }
            }
            None => {
                // reasons already recorded
            }
        }
        return;
    }

    if seal.hash.is_none() && seal.hash2.is_none() {
        ctx.err(&display, "seal has no digest");
        return;
    }
    let data = match std::fs::read(abs) {
        Ok(d) => d,
        Err(e) => {
            ctx.err(&display, format!("cannot read: {e}"));
            return;
        }
    };
    ctx.files_hashed += 1;
    if let Some(h) = &seal.hash2 {
        if &digest_sha256(&data) != h {
            ctx.err(&display, "contents do not match the sealed SHA-256 digest");
        }
    }
    if let Some(h) = &seal.hash {
        if &digest_sha1(&data) != h {
            ctx.err(&display, "contents do not match the sealed SHA-1 digest");
        }
    }
}

// ---------------------------------------------------------------------------
// Requirement language (subset)
// ---------------------------------------------------------------------------

pub mod requirement {
    //! Parser/evaluator for the textual code requirement language.
    //!
    //! Supported:
    //!
    //! ```text
    //! expr   := or
    //! or     := and ("or" and)*
    //! and    := unary ("and" unary)*
    //! unary  := "!" unary | "(" expr ")" | primary
    //! primary:= "identifier" STR
    //!         | "anchor" "apple" "generic"
    //!         | "certificate" POS "[" field "]" ("exists" | ("=" | "!=") STR)
    //!         | "certificate" POS "=" "H" STR          (STR = 40 hex digits, SHA-1 of the certificate)
    //!         | "info" "[" key "]" ("exists" | ("=" | "!=") STR)
    //! POS    := "leaf" | "root" | INT       (negative counts from the anchor)
    //! field  := "subject.OU" | "subject.CN" | "subject.O" | "subject.C" | "field." OID
    //! ```
    //!
    //! `anchor apple` (without `generic`), `anchor trusted`, `cdhash`,
    //! `entitlement`, `<`/`>` comparisons, `~` regexes and OID-valued field
    //! comparisons are rejected as unsupported rather than guessed at.

    use x509_certificate::CapturedX509Certificate;

    #[derive(Debug, Clone, PartialEq)]
    enum Tok {
        Word(String),
        Str(String),
        Sym(char),
        NotEq,
    }

    #[derive(Debug, Clone)]
    enum Pos {
        Leaf,
        Root,
        Idx(i64),
    }

    #[derive(Debug, Clone)]
    enum Test {
        Exists,
        Eq(String),
        Ne(String),
    }

    #[derive(Debug, Clone)]
    enum Expr {
        And(Box<Expr>, Box<Expr>),
        Or(Box<Expr>, Box<Expr>),
        Not(Box<Expr>),
        Identifier(String),
        AnchorAppleGeneric,
        Cert(Pos, String, Test),
        /// `certificate <pos> = H"<40 hex>"`: SHA-1 of the DER certificate (Apple's definition).
        CertHash(Pos, Vec<u8>),
        Info(String, Test),
    }

    fn lex(s: &str) -> Result<Vec<Tok>, String> {
        let cs: Vec<char> = s.chars().collect();
        let mut i = 0;
        let mut out = vec![];
        while i < cs.len() {
            let c = cs[i];
            if c.is_whitespace() {
                i += 1;
            } else if c == '/' && cs.get(i + 1) == Some(&'*') {
                i += 2;
                loop {
                    if i + 1 >= cs.len() {
                        return Err("unterminated comment".into());
                    }
                    if cs[i] == '*' && cs[i + 1] == '/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if c == '"' {
                i += 1;
                let mut v = String::new();
                loop {
                    match cs.get(i) {
                        None => return Err("unterminated string".into()),
                        Some('"') => {
                            i += 1;
                            break;
                        }
                        Some('\\') => {
                            i += 1;
                            v.push(*cs.get(i).ok_or("bad escape")?);
                            i += 1;
                        }
                        Some(ch) => {
                            v.push(*ch);
                            i += 1;
                        }
                    }
                }
                out.push(Tok::Str(v));
            } else if c == '!' && cs.get(i + 1) == Some(&'=') {
                out.push(Tok::NotEq);
                i += 2;
            } else if "()[]=!".contains(c) {
                out.push(Tok::Sym(c));
                i += 1;
            } else if c.is_alphanumeric() || "._-:+@/".contains(c) {
                let start = i;
                while i < cs.len() && (cs[i].is_alphanumeric() || "._-:+@/".contains(cs[i])) {
                    i += 1;
                }
                out.push(Tok::Word(cs[start..i].iter().collect()));
            } else {
                return Err(format!("unsupported character '{c}' in requirement"));
            }
        }
        Ok(out)
    }

    struct P {
        t: Vec<Tok>,
        i: usize,
    }

    impl P {
        fn peek(&self) -> Option<&Tok> {
            self.t.get(self.i)
        }
        fn next(&mut self) -> Option<Tok> {
            let t = self.t.get(self.i).cloned();
            self.i += 1;
            t
        }
        fn word(&mut self, w: &str) -> bool {
            if matches!(self.peek(), Some(Tok::Word(x)) if x == w) {
                self.i += 1;
                true
            } else {
                false
            }
        }
        fn sym(&mut self, c: char) -> Result<(), String> {
            match self.next() {
                Some(Tok::Sym(x)) if x == c => Ok(()),
                other => Err(format!("expected '{c}', found {other:?}")),
            }
        }
        fn value(&mut self) -> Result<String, String> {
            match self.next() {
                Some(Tok::Str(s)) | Some(Tok::Word(s)) => Ok(s),
                other => Err(format!("expected a value, found {other:?}")),
            }
        }

        fn or(&mut self) -> Result<Expr, String> {
            let mut l = self.and()?;
            while self.word("or") {
                l = Expr::Or(Box::new(l), Box::new(self.and()?));
            }
            Ok(l)
        }
        fn and(&mut self) -> Result<Expr, String> {
            let mut l = self.unary()?;
            while self.word("and") {
                l = Expr::And(Box::new(l), Box::new(self.unary()?));
            }
            Ok(l)
        }
        fn unary(&mut self) -> Result<Expr, String> {
            match self.peek() {
                Some(Tok::Sym('!')) => {
                    self.i += 1;
                    Ok(Expr::Not(Box::new(self.unary()?)))
                }
                Some(Tok::Sym('(')) => {
                    self.i += 1;
                    let e = self.or()?;
                    self.sym(')')?;
                    Ok(e)
                }
                _ => self.primary(),
            }
        }
        fn test(&mut self) -> Result<Test, String> {
            if self.word("exists") {
                return Ok(Test::Exists);
            }
            // Apple's printer renders "exists" as a comment, so a bare field
            // reference followed by the end of an operand means "exists".
            match self.peek() {
                None | Some(Tok::Sym(')')) => return Ok(Test::Exists),
                Some(Tok::Word(w)) if w == "and" || w == "or" => return Ok(Test::Exists),
                _ => {}
            }
            match self.next() {
                Some(Tok::Sym('=')) => Ok(Test::Eq(self.value()?)),
                Some(Tok::NotEq) => Ok(Test::Ne(self.value()?)),
                other => Err(format!("unsupported comparison {other:?} (only exists, = and != are supported)")),
            }
        }
        fn bracket_key(&mut self) -> Result<String, String> {
            self.sym('[')?;
            let mut key = String::new();
            loop {
                match self.next() {
                    Some(Tok::Sym(']')) => break,
                    Some(Tok::Word(w)) | Some(Tok::Str(w)) => key.push_str(&w),
                    other => return Err(format!("bad bracket expression: {other:?}")),
                }
            }
            Ok(key)
        }
        fn primary(&mut self) -> Result<Expr, String> {
            if self.word("identifier") {
                return Ok(Expr::Identifier(self.value()?));
            }
            if self.word("anchor") {
                if self.word("apple") {
                    if self.word("generic") {
                        return Ok(Expr::AnchorAppleGeneric);
                    }
                    return Err("'anchor apple' (Apple-signed system code) is not supported; only 'anchor apple generic'".into());
                }
                return Err("unsupported anchor form".into());
            }
            if self.word("certificate") || self.word("cert") {
                let pos = match self.next() {
                    Some(Tok::Word(w)) if w == "leaf" => Pos::Leaf,
                    Some(Tok::Word(w)) if w == "root" => Pos::Root,
                    Some(Tok::Word(w)) => Pos::Idx(w.parse::<i64>().map_err(|_| format!("bad certificate position '{w}'"))?),
                    other => return Err(format!("bad certificate position {other:?}")),
                };
                if matches!(self.peek(), Some(Tok::Sym('='))) {
                    self.i += 1;
                    if !self.word("H") {
                        return Err("expected H\"<hex>\" after 'certificate <position> ='".into());
                    }
                    let hex = match self.next() {
                        Some(Tok::Str(h)) => h,
                        other => return Err(format!("expected a quoted hex hash after H, found {other:?}")),
                    };
                    let bytes = decode_hex(&hex).filter(|b| b.len() == 20).ok_or_else(|| {
                        format!("certificate hash must be exactly 40 hex digits (SHA-1), got \"{hex}\"")
                    })?;
                    return Ok(Expr::CertHash(pos, bytes));
                }
                let field = self.bracket_key()?;
                let test = self.test()?;
                return Ok(Expr::Cert(pos, field, test));
            }
            if self.word("info") {
                let key = self.bracket_key()?;
                return Ok(Expr::Info(key, self.test()?));
            }
            Err(format!("unsupported requirement syntax near {:?}", self.peek()))
        }
    }

    fn decode_hex(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 || !s.is_ascii() {
            return None;
        }
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
    }

    fn cert_at<'a>(chain: &'a [CapturedX509Certificate], pos: &Pos) -> Option<&'a CapturedX509Certificate> {
        match pos {
            Pos::Leaf => chain.first(),
            Pos::Root => chain.last(),
            Pos::Idx(n) if *n >= 0 => chain.get(*n as usize),
            Pos::Idx(n) => {
                let i = chain.len() as i64 + *n;
                if i >= 0 { chain.get(i as usize) } else { None }
            }
        }
    }

    fn subject_attr(cert: &CapturedX509Certificate, which: &str) -> Result<Vec<String>, String> {
        let oid = match which {
            "OU" => "2.5.4.11",
            "CN" => "2.5.4.3",
            "O" => "2.5.4.10",
            "C" => "2.5.4.6",
            other => return Err(format!("unsupported subject attribute '{other}'")),
        };
        Ok(cert
            .subject_name()
            .iter_attributes()
            .filter(|a| a.typ.to_string() == oid)
            .filter_map(|a| a.value.to_string().ok())
            .collect())
    }

    fn eval_cert(cert: Option<&CapturedX509Certificate>, field: &str, test: &Test) -> Result<bool, String> {
        let cert = match cert {
            Some(c) => c,
            None => return Ok(false),
        };
        if let Some(oid) = field.strip_prefix("field.") {
            return match test {
                Test::Exists => Ok(cert.iter_extensions().any(|e| e.id.to_string() == oid)),
                _ => Err("comparing certificate extension values is not supported".into()),
            };
        }
        if let Some(attr) = field.strip_prefix("subject.") {
            let vals = subject_attr(cert, attr)?;
            return Ok(match test {
                Test::Exists => !vals.is_empty(),
                Test::Eq(v) => vals.iter().any(|x| x == v),
                Test::Ne(v) => !vals.iter().any(|x| x == v),
            });
        }
        Err(format!("unsupported certificate field '{field}'"))
    }

    fn eval(e: &Expr, ident: &str, chain: &[CapturedX509Certificate], info: Option<&plist::Dictionary>) -> Result<bool, String> {
        Ok(match e {
            Expr::And(a, b) => eval(a, ident, chain, info)? && eval(b, ident, chain, info)?,
            Expr::Or(a, b) => eval(a, ident, chain, info)? || eval(b, ident, chain, info)?,
            Expr::Not(a) => !eval(a, ident, chain, info)?,
            Expr::Identifier(i) => ident == i,
            // The chain handed to us has already been verified up to an Apple root.
            Expr::AnchorAppleGeneric => !chain.is_empty(),
            Expr::Cert(pos, field, test) => eval_cert(cert_at(chain, pos), field, test)?,
            Expr::CertHash(pos, want) => match cert_at(chain, pos) {
                Some(c) => {
                    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, c.constructed_data()).as_ref()
                        == want.as_slice()
                }
                None => false,
            },
            Expr::Info(key, test) => {
                let v = info.and_then(|d| d.get(key)).and_then(|v| v.as_string());
                match test {
                    Test::Exists => v.is_some(),
                    Test::Eq(x) => v == Some(x.as_str()),
                    Test::Ne(x) => v != Some(x.as_str()),
                }
            }
        })
    }

    /// Evaluate `text` for code with the given identifier and verified chain.
    pub fn evaluate(
        text: &str,
        identifier: &str,
        chain: &[CapturedX509Certificate],
        info: Option<&plist::Dictionary>,
    ) -> Result<bool, String> {
        let mut p = P { t: lex(text)?, i: 0 };
        let e = p.or()?;
        if p.i < p.t.len() {
            return Err(format!("unexpected trailing input at {:?}", p.t[p.i]));
        }
        eval(&e, identifier, chain, info)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn parses(s: &str) -> bool {
            let mut p = P { t: lex(s).unwrap(), i: 0 };
            p.or().is_ok() && p.i == p.t.len()
        }

        #[test]
        fn real_world_requirements_parse() {
            assert!(parses(r#"identifier "com.google.Chrome" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = "EQHXZ8M8AV""#));
            assert!(parses(r#"anchor apple generic and identifier "com.panic.Transmit" and (certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */ or certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = VE8FC488U5)"#));
        }

        #[test]
        fn unsupported_is_rejected() {
            for s in ["anchor apple", "cdhash H\"abcd\"", "entitlement[x] exists", "identifier \"a\" and certificate leaf[subject.CN] ~ \"x\""] {
                let r = evaluate(s, "a", &[], None);
                assert!(r.is_err(), "{s} should be rejected, got {r:?}");
            }
        }

        fn apple_root() -> CapturedX509Certificate {
            use x509_certificate::DigestAlgorithm;
            crate::apple_certificates::KnownCertificate::all_roots()
                .iter()
                .find(|c| {
                    c.fingerprint(DigestAlgorithm::Sha256).ok().map(|d| hex::encode(d.as_ref())).as_deref()
                        == Some("b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024")
                })
                .map(|c| (*c).clone())
                .expect("Apple Root CA")
        }

        /// `certificate <pos> = H"<sha1>"` (used by Omni Group's and Cyberduck's recipes).
        #[test]
        fn certificate_hash_requirement() {
            // SHA-1 of the Apple Root CA (published by Apple)
            const ROOT_SHA1: &str = "611e5b662c593a08ff58d14ae22452d198df6c60";
            let chain = [apple_root()];
            let r = |req: &str| evaluate(req, "a", &chain, None);
            assert_eq!(r(&format!("certificate root = H\"{ROOT_SHA1}\"")), Ok(true));
            assert_eq!(r(&format!("certificate leaf = H\"{}\"", ROOT_SHA1.to_uppercase())), Ok(true));
            assert_eq!(r(&format!("certificate leaf = H\"{ROOT_SHA1}\" and identifier \"a\"")), Ok(true));
            // different hash, flipped last nibble: false, not an error
            assert_eq!(r("certificate root = H\"611e5b662c593a08ff58d14ae22452d198df6c61\""), Ok(false));
            // position outside the chain: false
            assert_eq!(r(&format!("certificate 3 = H\"{ROOT_SHA1}\"")), Ok(false));
            // as an `or` alternative to a failing test it must not rescue it
            assert_eq!(r("identifier \"zzz\" and certificate root = H\"00\"").is_err(), true);
            assert_eq!(
                r("identifier \"zzz\" and certificate root = H\"0000000000000000000000000000000000000000\""),
                Ok(false)
            );
        }

        #[test]
        fn malformed_certificate_hash_is_rejected() {
            let chain = [apple_root()];
            for s in [
                "certificate leaf = \"611e5b662c593a08ff58d14ae22452d198df6c60\"", // missing H
                "certificate leaf = H611e5b662c593a08ff58d14ae22452d198df6c60",    // not quoted
                "certificate leaf = H\"611e5b662c593a08ff58d14ae22452d198df6c\"",   // too short
                "certificate leaf = H\"zz1e5b662c593a08ff58d14ae22452d198df6c60\"", // not hex
                "certificate leaf = H\"611e5b662c593a08ff58d14ae22452d198df6c6011\"", // too long
                "certificate leaf != H\"611e5b662c593a08ff58d14ae22452d198df6c60\"", // != not supported
                "cdhash H\"611e5b662c593a08ff58d14ae22452d198df6c60\"",
            ] {
                assert!(evaluate(s, "a", &chain, None).is_err(), "{s} should be rejected");
            }
        }

        #[test]
        fn boolean_logic_and_identifier() {
            assert_eq!(evaluate(r#"identifier "a" or identifier "b""#, "b", &[], None), Ok(true));
            assert_eq!(evaluate(r#"identifier "a" and !identifier "b""#, "a", &[], None), Ok(true));
            assert_eq!(evaluate(r#"identifier "a" and identifier "b""#, "a", &[], None), Ok(false));
            assert_eq!(evaluate(r#"identifier "a" )"#, "a", &[], None).is_err(), true);
        }
    }
}
