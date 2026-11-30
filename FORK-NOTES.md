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

## Timestamps and expired certificates
Developer ID certificates last about five years, but signatures stay valid forever if they were timestamped (that is what `codesign` does).
When a certificate has expired, `verify-strict` falls back to the time of the signature's RFC 3161 token, but only a *trusted* one: the
token's own CMS signature verifies; its signer chains (all signatures) to a built-in Apple root, is valid at the token time and carries
the time-stamping key usage; and its message imprint equals the hash of this very signature, so it cannot be transplanted. The result is
a `warning` naming the time used. `--at <time>` evaluates at an explicit instant and disables the fallback. A token that fails any check
gives the original "expired" error.

## CMS signatures without signed attributes
Some older tools (e.g. a 2017 Adobe updater pkg) sign the content directly with no signed attributes, which RFC 5652 permits and
OpenSSL accepts. The CMS library used here rejects those, so `trust::verify_signer_over_content` verifies that case itself (RSA PKCS#1 v1.5
over the digest of the content). Found by the recipe CI as a false rejection and cross-checked with `openssl cms -verify`.

## Gaps fixed on branch `sigfix` (found by the recipe CI)
- **`certificate <pos> = H"<sha1>"` requirements** (OmniOutliner4/OmniGraffle6 recipes; Cyberduck's `or certificate root = H"..."`). Evaluates the
  SHA-1 of the DER certificate at that chain position, as Apple defines it. Exactly 40 hex digits and `=` only; `!=`, other digest sizes, `cdhash`
  stay errors. The chain was already verified to an Apple root, so this only narrows what is accepted. Tests: unit tests in `verify_bundle.rs`
  and `tests-extra/negative_sigfix_tests.py`.
- **Signing-time attribute with seconds = 60** (OmniGraffle 6.6.2 plug-ins: UTCTime `170104212560Z`). The CMS crate's decoder rejected the whole signature.
  `third_party/cryptographic-message-syntax` is a vendored copy of crates.io 0.28.0 (wired in with `[patch.crates-io]`) with one local change:
  exactly that encoding (tag 0x17, 13 bytes of digits + `Z`, ss = `60`) is read with the seconds clamped to 59. Anything else still errors. Nothing
  trusts that attribute (expiry fallback uses the verified RFC 3161 token only), and the signature still covers its exact bytes, so editing it breaks
  the signature (tamper tests in `negative_sigfix_tests.py`).
- A file named `*.pkg`/`*.mpkg` that is not a xar archive now says so (and notes when it is an HTML page) instead of a Mach-O parse error.

## Known genuine failure: Adium 1.5.10.4
Five frameworks (AIUtilities, Adium, AutoHyperlinks, libotr, libpurple) carry a code signature on the bare Mach-O whose Info.plist/CodeResources special
slots are empty (slot 1 is all zeroes, no slot 3), and the app's CodeResources seals a different cdhash for each of them than any CodeDirectory they
contain (SHA-1, SHA-256 alternate). The other frameworks of the same app (Sparkle, libgpgerror, ...) verify, so the seal computation is right. Not changed.

## What it does not do
Revocation; notarization tickets; Gatekeeper/XProtect policy; `anchor apple` (non-generic), `cdhash`, `entitlement`, regex/ordered comparisons in
requirements; `.mpkg`, `.xip`, DMG signatures; ad-hoc signatures are rejected on purpose.
Not reviewed by anyone but the author. Treat a pass as "no tampering found by this tool", not as Apple's verdict.
