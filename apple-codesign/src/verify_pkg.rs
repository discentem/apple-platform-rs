// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Strict verification of signed flat installer packages (`.pkg`).
//!
//! Replaces `pkgutil --check-signature` for Developer ID / Mac installer
//! packages. Fails closed. Checks:
//!
//! * the table-of-contents checksum matches the archive,
//! * the CMS signature verifies and signs exactly that checksum,
//! * the signer chains (every signature checked) to a built-in Apple root and is
//!   an installer certificate, valid at the evaluation time,
//! * every file's archived and extracted checksums match the table of contents,
//!   so a swapped payload is caught even though the signature covers only the table.
//!
//! Apple's tools write two signatures over that checksum, a CMS signature and an RSA
//! signature (PKCS#1 v1.5 with the checksum used directly as the digest). Both are
//! verified when present and must come from the same certificate; a package with only one
//! of them is accepted (RSA-only is flagged as a warning). Revocation and notarization
//! are not checked.

use {
    crate::{
        certificate::{AppleCertificate, ExtendedKeyUsagePurpose},
        trust,
        verify_bundle::{Finding, Identity, Options, Report},
    },
    apple_xar::{
        reader::XarReader,
        table_of_contents::ChecksumType,
    },
    std::{fs::File, io::Write, path::Path},
};

enum Hasher {
    Ring(ring::digest::Context),
    Md5(md5::Md5),
}

struct HashWriter {
    hasher: Hasher,
    len: u64,
}

impl HashWriter {
    fn new(t: ChecksumType) -> Result<Self, String> {
        use md5::Digest as _;
        let hasher = match t {
            ChecksumType::Sha1 => Hasher::Ring(ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY)),
            ChecksumType::Sha256 => Hasher::Ring(ring::digest::Context::new(&ring::digest::SHA256)),
            ChecksumType::Sha512 => Hasher::Ring(ring::digest::Context::new(&ring::digest::SHA512)),
            ChecksumType::Md5 => Hasher::Md5(md5::Md5::new()),
            ChecksumType::None => return Err("file has no checksum".into()),
        };
        Ok(Self { hasher, len: 0 })
    }

    fn finish(self) -> (Vec<u8>, u64) {
        use md5::Digest as _;
        let d = match self.hasher {
            Hasher::Ring(c) => c.finish().as_ref().to_vec(),
            Hasher::Md5(h) => h.finalize().to_vec(),
        };
        (d, self.len)
    }
}

impl Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use md5::Digest as _;
        match &mut self.hasher {
            Hasher::Ring(c) => c.update(buf),
            Hasher::Md5(h) => h.update(buf),
        }
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Verify Apple's xar RSA signature: PKCS#1 v1.5 where the signed "hash" is the TOC checksum itself.
fn verify_rsa_prehashed(
    cert: &x509_certificate::CapturedX509Certificate,
    ctype: ChecksumType,
    checksum: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    use rsa::{pkcs1::DecodeRsaPublicKey, Pkcs1v15Sign, RsaPublicKey};

    // DER DigestInfo prefixes (RFC 8017 section 9.2 note 1).
    let prefix: &[u8] = match ctype {
        ChecksumType::Sha1 => &[0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14],
        ChecksumType::Sha256 => &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20],
        other => return Err(format!("unsupported checksum algorithm {other} for the RSA signature")),
    };
    let key = RsaPublicKey::from_pkcs1_der(&cert.public_key_data())
        .map_err(|e| format!("not an RSA certificate: {e}"))?;
    let scheme = Pkcs1v15Sign {
        hash_len: Some(checksum.len()),
        prefix: prefix.into(),
    };
    key.verify(scheme, checksum, sig).map_err(|e| e.to_string())
}

fn err(findings: &mut Vec<Finding>, path: &Path, msg: impl ToString) {
    findings.push(Finding {
        severity: "error",
        path: path.display().to_string(),
        message: msg.to_string(),
    });
}

pub fn verify_pkg(path: &Path, opts: &Options) -> Report {
    let mut findings = vec![];
    let mut files_hashed = 0usize;
    let identity = verify_pkg_inner(path, opts, &mut findings, &mut files_hashed);

    if opts.requirement.is_some() {
        err(
            &mut findings,
            path,
            "code requirements do not apply to installer packages; pin the signer by comparing the certificate chain names",
        );
    }

    let ok = identity.is_some() && !findings.iter().any(|f| f.severity == "error");
    Report {
        kind: "pkg",
        path: path.display().to_string(),
        identity,
        requirement: opts.requirement.clone(),
        requirement_satisfied: opts.requirement.as_ref().map(|_| false),
        files_hashed,
        nested_code_verified: 0,
        findings,
        ok,
    }
}

fn verify_pkg_inner(
    path: &Path,
    opts: &Options,
    findings: &mut Vec<Finding>,
    files_hashed: &mut usize,
) -> Option<Identity> {
    let fh = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            err(findings, path, format!("cannot open: {e}"));
            return None;
        }
    };
    let mut xar = match XarReader::new(fh) {
        Ok(x) => x,
        Err(e) => {
            err(findings, path, format!("not a valid xar archive: {e}"));
            return None;
        }
    };

    // 1. table of contents checksum
    match xar.verify_table_of_contents_checksum() {
        Ok(true) => {}
        Ok(false) => {
            err(findings, path, "TOC checksum does not match: archive table of contents was modified");
            return None;
        }
        Err(e) => {
            err(findings, path, format!("cannot check TOC checksum: {e}"));
            return None;
        }
    }
    let (ctype, checksum) = match xar.checksum() {
        Ok(c) => c,
        Err(e) => {
            err(findings, path, format!("cannot read TOC checksum: {e}"));
            return None;
        }
    };

    // 2. signatures over exactly that checksum. Apple's tools write two: a CMS signature and an
    // RSA signature. Both sign the TOC checksum; the RSA one signs it as an already-computed
    // digest (PKCS#1 v1.5 with a DigestInfo around the checksum, no second hash).
    let signed_data = match xar.cms_signature() {
        Ok(s) => s,
        Err(e) => {
            err(findings, path, format!("cannot parse CMS signature: {e}"));
            return None;
        }
    };
    let rsa = match xar.rsa_signature() {
        Ok(r) => r,
        Err(e) => {
            err(findings, path, format!("cannot read RSA signature: {e}"));
            return None;
        }
    };

    let chain = match (&signed_data, &rsa) {
        (None, None) => {
            err(findings, path, "package is not signed");
            return None;
        }
        (Some(sd), _) => {
            let signers: Vec<_> = sd.signers().collect();
            if signers.len() != 1 {
                err(findings, path, format!("expected exactly one CMS signer, found {}", signers.len()));
                return None;
            }
            let signer = signers[0];
            if let Err(e) = signer.verify_signature_with_signed_data(sd) {
                err(findings, path, format!("CMS signature does not verify: {e}"));
                return None;
            }
            if let Err(e) = signer.verify_message_digest_with_content(&checksum) {
                err(findings, path, format!("CMS signature does not cover the table of contents checksum: {e}"));
                return None;
            }
            match trust::build_chain(sd, signer) {
                Ok(c) => c,
                Err(e) => {
                    err(findings, path, format!("certificate chain: {e}"));
                    return None;
                }
            }
        }
        (None, Some((_sig, certs))) => {
            // Older packages carry only the RSA signature.
            let leaf = match certs.first() {
                Some(l) => l.clone(),
                None => {
                    err(findings, path, "RSA signature carries no certificate");
                    return None;
                }
            };
            findings.push(Finding {
                severity: "warning",
                path: path.display().to_string(),
                message: "package has only the RSA signature (no CMS signature)".into(),
            });
            match trust::build_chain_from(leaf, certs.clone()) {
                Ok(c) => c,
                Err(e) => {
                    err(findings, path, format!("certificate chain: {e}"));
                    return None;
                }
            }
        }
    };

    // The RSA signature, when present, must verify and come from the same certificate.
    if let Some((sig, certs)) = &rsa {
        match certs.first() {
            Some(c) if c.constructed_data() == chain[0].constructed_data() => {
                if let Err(e) = verify_rsa_prehashed(c, ctype, &checksum, sig) {
                    err(findings, path, format!("RSA signature does not verify: {e}"));
                    return None;
                }
            }
            _ => {
                err(findings, path, "RSA signature was made by a different certificate than the one that chains to Apple");
                return None;
            }
        }
    }

    // 3. certificate policy
    let now = opts.at.unwrap_or_else(chrono::Utc::now);
    if let Err(e) = trust::check_validity(&chain, now) {
        err(findings, path, e);
        return None;
    }
    let ekus = chain[0].apple_extended_key_usage_purposes();
    if !ekus.contains(&ExtendedKeyUsagePurpose::DeveloperIdInstaller)
        && !ekus.contains(&ExtendedKeyUsagePurpose::ThirdPartyMacDeveloperInstaller)
    {
        err(findings, path, "signing certificate is not an Apple installer certificate");
        return None;
    }

    // 4. every file's recorded checksums
    let files = match xar.files() {
        Ok(f) => f,
        Err(e) => {
            err(findings, path, format!("cannot list archive files: {e}"));
            return None;
        }
    };
    for (name, file) in files {
        let data = match &file.data {
            Some(d) => d.clone(),
            None => continue,
        };

        let mut archived = match HashWriter::new(data.archived_checksum.style) {
            Ok(h) => h,
            Err(e) => {
                err(findings, path, format!("{name}: {e}"));
                continue;
            }
        };
        if let Err(e) = xar.write_file_data_heap_from_file(&file, &mut archived) {
            err(findings, path, format!("{name}: cannot read data: {e}"));
            continue;
        }
        let (digest, _) = archived.finish();
        if hex::encode(&digest) != data.archived_checksum.checksum.to_lowercase() {
            err(findings, path, format!("{name}: archived checksum mismatch (file data was modified)"));
            continue;
        }

        let mut extracted = match HashWriter::new(data.extracted_checksum.style) {
            Ok(h) => h,
            Err(e) => {
                err(findings, path, format!("{name}: {e}"));
                continue;
            }
        };
        if let Err(e) = xar.write_file_data_decoded_from_file(&file, &mut extracted) {
            err(findings, path, format!("{name}: cannot decode data: {e}"));
            continue;
        }
        let (digest, len) = extracted.finish();
        if hex::encode(&digest) != data.extracted_checksum.checksum.to_lowercase() {
            err(findings, path, format!("{name}: extracted checksum mismatch"));
        } else if len != data.size {
            err(findings, path, format!("{name}: size {len} does not match recorded size {}", data.size));
        }
        *files_hashed += 1;
    }

    Some(Identity {
        path: path.display().to_string(),
        identifier: String::new(),
        team_id: chain[0].apple_team_id(),
        cdhashes: vec![hex::encode(&checksum)],
        chain: trust::names(&chain),
    })
}
