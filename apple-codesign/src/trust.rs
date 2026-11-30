// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Certificate trust evaluation shared by the strict verifiers
//! ([crate::verify_bundle] and [crate::verify_pkg]).
//!
//! The only trust anchors are the Apple root CAs compiled into this crate
//! (see [KnownCertificate]). A chain is accepted only if every signature from
//! the signing certificate up to one of those roots verifies.

use {
    crate::apple_certificates::KnownCertificate,
    chrono::{DateTime, Utc},
    cryptographic_message_syntax::{SignedData, SignerInfo},
    x509_certificate::CapturedX509Certificate,
};

const MAX_CHAIN: usize = 8;

/// Whether `cert` is byte-for-byte one of the built-in Apple root CAs.
pub fn is_known_root(cert: &CapturedX509Certificate) -> bool {
    KnownCertificate::all_roots()
        .iter()
        .any(|r| r.constructed_data() == cert.constructed_data())
}

/// Build and cryptographically verify the chain for a CMS signer.
///
/// Returns the chain leaf-first, ending in a built-in Apple root.
pub fn build_chain(
    signed_data: &SignedData,
    signer: &SignerInfo,
) -> Result<Vec<CapturedX509Certificate>, String> {
    let (issuer, serial) = signer
        .certificate_issuer_and_serial()
        .ok_or("signer does not identify its certificate by issuer and serial")?;
    let leaf = signed_data
        .certificates()
        .find(|c| c.issuer_name() == issuer && c.serial_number_asn1() == serial)
        .ok_or("signing certificate is not embedded in the signature")?
        .clone();

    build_chain_from(leaf, signed_data.certificates().cloned().collect())
}

/// Build and verify a chain from a signing certificate and a pool of untrusted
/// intermediates (typically embedded in the signature).
pub fn build_chain_from(
    leaf: CapturedX509Certificate,
    mut pool: Vec<CapturedX509Certificate>,
) -> Result<Vec<CapturedX509Certificate>, String> {
    pool.extend(KnownCertificate::all().iter().map(|c| (*c).clone()));

    let mut chain = vec![leaf];
    loop {
        let cur = chain.last().unwrap().clone();
        if is_known_root(&cur) {
            return Ok(chain);
        }
        if chain.len() >= MAX_CHAIN {
            return Err("chain too long".into());
        }
        let next = pool.iter().find(|cand| {
            cur.issuer_name() == cand.subject_name()
                && cand.constructed_data() != cur.constructed_data()
                && cur.verify_signed_by_certificate(cand).is_ok()
        });
        match next {
            Some(n) => chain.push(n.clone()),
            None => return Err("does not chain to a known Apple root CA".into()),
        }
    }
}

/// The certificate a CMS signer identifies (by issuer and serial) among those embedded in the signature.
pub fn signer_certificate(signed_data: &SignedData, signer: &SignerInfo) -> Option<CapturedX509Certificate> {
    let (issuer, serial) = signer.certificate_issuer_and_serial()?;
    signed_data
        .certificates()
        .find(|c| c.issuer_name() == issuer && c.serial_number_asn1() == serial)
        .cloned()
}

/// DER DigestInfo prefixes (RFC 8017 section 9.2 note 1) for the digests we accept in PKCS#1 v1.5 signatures.
pub const DIGEST_INFO_SHA1: &[u8] = &[0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];
pub const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

/// Verify an RSA PKCS#1 v1.5 signature over an already-computed digest.
pub fn rsa_verify_prehashed(
    cert: &CapturedX509Certificate,
    digest_info_prefix: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    use rsa::{pkcs1::DecodeRsaPublicKey, Pkcs1v15Sign, RsaPublicKey};
    let key = RsaPublicKey::from_pkcs1_der(&cert.public_key_data()).map_err(|e| format!("not an RSA certificate: {e}"))?;
    let scheme = Pkcs1v15Sign {
        hash_len: Some(digest.len()),
        prefix: digest_info_prefix.into(),
    };
    key.verify(scheme, digest, sig).map_err(|e| e.to_string())
}

/// Verify that `signer` signed `content` (detached).
///
/// With signed attributes the library does the work (signature over the attributes, and the attributes' message digest
/// must equal the content digest). Some older tools omit signed attributes; RFC 5652 section 5.4 then says the signature
/// is computed over the content itself, which the library does not handle, so that case is verified here (RSA only).
pub fn verify_signer_over_content(signed_data: &SignedData, signer: &SignerInfo, content: &[u8]) -> Result<(), String> {
    use x509_certificate::DigestAlgorithm;
    if signer.signed_attributes().is_some() {
        signer
            .verify_signature_with_signed_data(signed_data)
            .map_err(|e| format!("CMS signature does not verify: {e}"))?;
        return signer
            .verify_message_digest_with_content(content)
            .map_err(|e| format!("CMS signature does not cover the signed content: {e}"));
    }
    let cert = signer_certificate(signed_data, signer).ok_or("signing certificate is not embedded in the signature")?;
    let (alg, prefix) = match signer.digest_algorithm() {
        DigestAlgorithm::Sha1 => (&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, DIGEST_INFO_SHA1),
        DigestAlgorithm::Sha256 => (&ring::digest::SHA256, DIGEST_INFO_SHA256),
        other => return Err(format!("unsupported digest algorithm {other:?} for a CMS signature without signed attributes")),
    };
    let digest = ring::digest::digest(alg, content);
    rsa_verify_prehashed(&cert, prefix, digest.as_ref(), signer.signature())
        .map_err(|e| format!("CMS signature (no signed attributes) does not verify: {e}"))
}

/// Every certificate in the chain must be valid at `at`.
pub fn check_validity(chain: &[CapturedX509Certificate], at: DateTime<Utc>) -> Result<(), String> {
    for cert in chain {
        if !cert.time_constraints_valid(Some(at)) {
            return Err(format!(
                "certificate '{}' is not valid at {} (valid {} to {}); trusted-timestamp fallback is not implemented, pass an explicit time to evaluate at signing time",
                cert.subject_common_name().unwrap_or_default(),
                at.to_rfc3339(),
                cert.validity_not_before().to_rfc3339(),
                cert.validity_not_after().to_rfc3339()
            ));
        }
    }
    Ok(())
}

/// Evaluate chain validity at `now`; if a certificate has expired, fall back to the time of a *trusted*
/// RFC 3161 timestamp on the signature (what `codesign` does). `explicit` (an `--at` time) disables the
/// fallback. Returns an informational note when the fallback was used.
pub fn check_validity_with_timestamp(
    chain: &[CapturedX509Certificate],
    signer: &SignerInfo,
    now: DateTime<Utc>,
    explicit: bool,
) -> Result<Option<String>, String> {
    let first = match check_validity(chain, now) {
        Ok(()) => return Ok(None),
        Err(e) => e,
    };
    if explicit {
        return Err(first);
    }
    match trusted_signing_time(signer) {
        Ok(Some(t)) if t <= now => {
            check_validity(chain, t).map_err(|e| format!("{first}; also not valid at the trusted timestamp: {e}"))?;
            Ok(Some(format!(
                "certificate expired; valid at the trusted timestamp {}",
                t.to_rfc3339()
            )))
        }
        Ok(Some(_)) => Err(format!("{first}; the trusted timestamp is in the future")),
        Ok(None) => Err(format!("{first}; the signature has no trusted timestamp")),
        Err(e) => Err(format!("{first}; the timestamp is not trustworthy: {e}")),
    }
}

/// Verify the RFC 3161 timestamp token attached to a CMS signer and return its time.
///
/// `Ok(None)`: no token. `Err`: a token exists but must not be trusted. Verified: the token's own CMS
/// signature and content digest; its signer chains (all signatures) to a built-in Apple root, is valid at
/// the token time and is a timestamping certificate; and the token's message imprint equals the hash
/// of *this* signer's signature value, so the token cannot be transplanted from another signature.
pub fn trusted_signing_time(signer: &SignerInfo) -> Result<Option<DateTime<Utc>>, String> {
    let token = match signer.time_stamp_token_signed_data() {
        Ok(Some(t)) => t,
        Ok(None) => return Ok(None),
        Err(e) => return Err(format!("unparseable timestamp token: {e}")),
    };
    let signers: Vec<_> = token.signers().collect();
    if signers.len() != 1 {
        return Err("timestamp token must have exactly one signer".into());
    }
    let ts = signers[0];
    ts.verify_signature_with_signed_data(&token).map_err(|e| format!("token signature: {e}"))?;
    ts.verify_message_digest_with_signed_data(&token).map_err(|e| format!("token digest: {e}"))?;
    let tst = token.signed_content().ok_or("timestamp token has no TSTInfo")?;
    let (imprint_alg, imprint, gen_time) = parse_tst_info(tst).ok_or("malformed TSTInfo")?;

    // imprint binds the token to the signature value it timestamps
    let alg = match imprint_alg.as_slice() {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => &ring::digest::SHA256,
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => &ring::digest::SHA384,
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => &ring::digest::SHA512,
        _ => return Err("unsupported timestamp imprint algorithm".into()),
    };
    if ring::digest::digest(alg, signer.signature()).as_ref() != imprint.as_slice() {
        return Err("timestamp does not cover this signature".into());
    }

    let chain = build_chain(&token, ts)?;
    check_validity(&chain, gen_time)?;
    // id-kp-timeStamping = 1.3.6.1.5.5.7.3.8, DER 2b 06 01 05 05 07 03 08, inside the extendedKeyUsage extension
    let tsa_ok = chain[0].iter_extensions().any(|e| {
        e.id.to_string() == "2.5.29.37"
            && e.value.to_bytes().windows(8).any(|w| w == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])
    });
    if !tsa_ok {
        return Err("timestamp signer is not a time-stamping certificate".into());
    }
    Ok(Some(gen_time))
}

/// Read one DER TLV: (tag, content, rest).
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let l0 = *d.get(1)? as usize;
    let (len, off) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 || d.len() < 2 + n {
            return None;
        }
        (d[2..2 + n].iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
    };
    if d.len() < off + len {
        return None;
    }
    Some((tag, &d[off..off + len], &d[off + len..]))
}

/// (imprint hash algorithm OID bytes, imprint, genTime) from a TSTInfo.
fn parse_tst_info(d: &[u8]) -> Option<(Vec<u8>, Vec<u8>, DateTime<Utc>)> {
    let (_t, seq, _) = tlv(d)?;
    let (_, _version, rest) = tlv(seq)?;
    let (_, _policy, rest) = tlv(rest)?;
    let (_, imprint, rest) = tlv(rest)?;
    let (_, alg_id, rest_imprint) = tlv(imprint)?;
    let (_, oid, _) = tlv(alg_id)?;
    let (_, hashed, _) = tlv(rest_imprint)?;
    let (_, _serial, rest) = tlv(rest)?;
    let (tag, gen, _) = tlv(rest)?;
    if tag != 0x18 || gen.len() < 15 {
        return None;
    }
    let s = std::str::from_utf8(gen).ok()?;
    let t = chrono::NaiveDateTime::parse_from_str(&s[..14], "%Y%m%d%H%M%S").ok()?;
    Some((oid.to_vec(), hashed.to_vec(), DateTime::from_naive_utc_and_offset(t, Utc)))
}

/// Common names of a chain, leaf first (the form `pkgutil --check-signature` prints).
pub fn names(chain: &[CapturedX509Certificate]) -> Vec<String> {
    chain
        .iter()
        .map(|c| c.subject_common_name().unwrap_or_default())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_certificate::DigestAlgorithm;

    /// The compiled-in roots are the trust anchor for everything; pin the one that
    /// matters to Apple's published fingerprint so a bad dependency update is noticed.
    /// Verify independently: curl -O https://www.apple.com/appleca/AppleIncRootCertificate.cer
    /// and openssl x509 -inform DER -in AppleIncRootCertificate.cer -noout -fingerprint -sha256
    #[test]
    fn apple_root_ca_is_pinned() {
        const APPLE_ROOT_CA_SHA256: &str =
            "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024";
        let found = KnownCertificate::all_roots().iter().any(|c| {
            c.fingerprint(DigestAlgorithm::Sha256)
                .map(|d| hex::encode(d.as_ref()) == APPLE_ROOT_CA_SHA256)
                .unwrap_or(false)
        });
        assert!(found, "built-in roots do not include the expected Apple Root CA");
    }
}
