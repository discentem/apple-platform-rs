# Fork notes: `rcodesign verify-bundle`

Local fork of [indygreg/apple-platform-rs](https://github.com/indygreg/apple-platform-rs) (branch `verify-bundle`, base `0ebbd2ef`).
Adds one subcommand and one module; nothing upstream is modified except registration lines in `lib.rs` and `cli/mod.rs`.

    rcodesign verify-bundle <APP-or-Mach-O> [-R <requirement>] [--at <RFC3339>] [--lenient] [--json]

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

## What it does not do
Revocation; notarization tickets; Gatekeeper/XProtect policy; trusted-timestamp fallback for expired certificates (the
timestamp token is not bound to the signature by upstream's `verify_time_stamp_token`, so I refuse to rely on it: pass
`--at <signing time>` explicitly); `anchor apple` (non-generic), `cdhash`, `entitlement`, regex/ordered comparisons in
requirements; `.mpkg`, `.xip`, DMG signatures; ad-hoc signatures are rejected on purpose.
Not reviewed by anyone but the author. Treat a pass as "no tampering found by this tool", not as Apple's verdict.
