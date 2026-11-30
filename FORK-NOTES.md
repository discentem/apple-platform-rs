# Fork notes: `rcodesign verify-strict`

Local fork of [indygreg/apple-platform-rs](https://github.com/indygreg/apple-platform-rs) (branch `verify-strict`, base `0ebbd2ef`).
Adds one subcommand and three modules (`trust.rs`, `verify_bundle.rs`, `verify_pkg.rs`); nothing upstream is modified except
registration lines in `lib.rs` and `cli/mod.rs`. One entry point handles flat `.pkg` installers, `.app`/`.framework` bundles and
plain Mach-O files, chosen by looking at the path.

    rcodesign verify-strict <APP-or-Mach-O> [-R <requirement>] [--at <RFC3339>] [--lenient] [--json]

Exit status 0 only when the report says OK. Output is a list of `error:`/`warning:` findings, identity and chain.

## Why
Upstream `rcodesign verify` says of itself that it is "known to be buggy and gives misleading results" and its source lists
as TODO: verify the CA chain, verify the chain reaches Apple, verify external slots, verify code_limit. Measured gap
(see `apple-codesign/tests-extra/negative_tests.py`): editing the identifier inside a CodeDirectory, without touching code, is
**accepted by stock `verify`** because nothing binds the CMS signature to the CodeDirectory.

## What it checks
Per Mach-O slice: CMS signature verifies; CMS message digest == digest of the raw primary CodeDirectory; every CodeDirectory
(incl. alternates) is listed in the signed `cdhashes` attribute; chain builds to a built-in Apple root with every signature
checked; all certificates valid at `--at`/now; leaf is a code-signing cert; plus the stock page/slot digest checks.
Per bundle: Info.plist and CodeResources bound by the main executable's special slots; every sealed file hashed (SHA-256/SHA-1);
every file present is sealed or omitted by the bundle's own rules2 (detects added files); symlinks sealed by target;
nested bundles/Mach-O verified recursively and cdhash-matched against the parent's seal.
Requirements (`-R`): subset of the language, see the doc comment in `verify_bundle.rs`. Unsupported syntax is an error.

## Installer packages (`.pkg`)
Replaces `pkgutil --check-signature`: the table-of-contents checksum is recomputed; the CMS signature must verify and sign exactly that
checksum; the signer must chain (every signature checked) to a built-in Apple root and be an installer certificate; and every file's
archived and extracted checksums are checked, so a swapped payload is caught. The reported `chain` is in the same leaf-first order and
spelling as `pkgutil --check-signature`, so recipes' `expected_authority_names` compare directly.
Apple's tools write two signatures over the TOC checksum, CMS and RSA. Both are verified when present and must come from the same
certificate. The RSA one is a standard PKCS#1 v1.5 signature in which the checksum itself is the digest (no second hash), which is why a
generic "hash then verify" check, including upstream's `verify_rsa_checksum_signature`, reports false on genuine packages. A package with only
one of the two is accepted (RSA-only gets a warning); the RSA-only path is untested because I have no such package.
Apple's pkg CMS signatures use SHA-1 (`sha1WithRSAEncryption`) because that is what the format specifies; this is accepted for pkgs.

## Trust anchors
Only the Apple roots compiled into the crate (`apple_certificates.rs`) are trusted. A unit test pins the Apple Root CA to its published
SHA-256 fingerprint. Certificates embedded in a signature are used only as untrusted chain material; a corrupted embedded copy of an Apple
CA is therefore harmless (the built-in one is used).

## Known tolerated mutations
Flipping bits in: ASN.1 NULL parameters, the value byte of a BOOLEAN (0xfe and 0xff both mean TRUE), a certificate's outer tag byte, embedded
copies of Apple CA certificates, and the unsigned timestamp token is accepted, because none of them change what is trusted.
Everything in the signing certificate, signer info, signed attributes and signature value is rejected (see `negative_pkg_tests.py`).

## What it does not do
Revocation; notarization tickets; Gatekeeper/XProtect policy; trusted-timestamp fallback for expired certificates (the
timestamp token is not bound to the signature by upstream's `verify_time_stamp_token`, so I refuse to rely on it: pass
`--at <signing time>` explicitly); `anchor apple` (non-generic), `cdhash`, `entitlement`, regex/ordered comparisons in
requirements; `.mpkg`, `.xip`, DMG signatures; ad-hoc signatures are rejected on purpose.
Not reviewed by anyone but the author. Treat a pass as "no tampering found by this tool", not as Apple's verdict.
