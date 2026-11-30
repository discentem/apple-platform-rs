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
