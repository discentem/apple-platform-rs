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
//! The legacy RSA signature that old tools also write is not verified (Apple signs a
//! pre-hashed form that cannot be checked with a generic RSA verifier); packages must
//! carry a CMS signature. Revocation and notarization are not checked.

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
    let (_ctype, checksum) = match xar.checksum() {
        Ok(c) => c,
        Err(e) => {
            err(findings, path, format!("cannot read TOC checksum: {e}"));
            return None;
        }
    };

    // 2. CMS signature over exactly that checksum
    let signed_data = match xar.cms_signature() {
        Ok(Some(s)) => s,
        Ok(None) => {
            err(findings, path, "package is not signed (no CMS signature)");
            return None;
        }
        Err(e) => {
            err(findings, path, format!("cannot parse CMS signature: {e}"));
            return None;
        }
    };
    let signers: Vec<_> = signed_data.signers().collect();
    if signers.len() != 1 {
        err(findings, path, format!("expected exactly one CMS signer, found {}", signers.len()));
        return None;
    }
    let signer = signers[0];
    if let Err(e) = signer.verify_signature_with_signed_data(&signed_data) {
        err(findings, path, format!("CMS signature does not verify: {e}"));
        return None;
    }
    if let Err(e) = signer.verify_message_digest_with_content(&checksum) {
        err(findings, path, format!("CMS signature does not cover the table of contents checksum: {e}"));
        return None;
    }

    // 3. certificate chain
    let chain = match trust::build_chain(&signed_data, signer) {
        Ok(c) => c,
        Err(e) => {
            err(findings, path, format!("certificate chain: {e}"));
            return None;
        }
    };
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
    // The legacy RSA signature, when present, must come from the same certificate.
    if let Ok(Some((_sig, certs))) = xar.rsa_signature() {
        if certs.first().map(|c| c.constructed_data()) != Some(chain[0].constructed_data()) {
            err(findings, path, "legacy RSA signature was made by a different certificate than the CMS signature");
        }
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
