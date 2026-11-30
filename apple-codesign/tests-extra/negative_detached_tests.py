#!/usr/bin/env python3
"""Tamper tests for resource-only bundles (no executable; signature in _CodeSignature/ files).

usage: negative_detached_tests.py RCODESIGN BUNDLE WORKDIR
BUNDLE is a genuinely signed bundle such as OmniOutliner.app/Contents/PlugIns/CSVExport.ooxsl. The untouched copy must
verify; every tampered copy must be rejected."""
import os, shutil, subprocess, sys

B, SRC, WORK = sys.argv[1:4]
shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(WORK)
C, SIG = "Contents/", "Contents/_CodeSignature/"


def flip(rel, off):
    def f(d):
        p = os.path.join(d, rel)
        b = bytearray(open(p, "rb").read())
        b[off] ^= 1
        open(p, "wb").write(b)
    return f


def rm(rel):
    return lambda d: os.remove(os.path.join(d, rel))


def add(rel, data):
    return lambda d: open(os.path.join(d, rel), "ab").write(data)


def rep(rel, a, b):
    def f(d):
        p = os.path.join(d, rel)
        x = open(p, "rb").read()
        assert a in x
        open(p, "wb").write(x.replace(a, b, 1))
    return f


CASES = [
    ("info_plist_byte", flip(C + "Info.plist", 300)),
    ("info_plist_add_executable", rep(C + "Info.plist", b"<key>CFBundleName</key>", b"<key>CFBundleExecutable</key><string>x</string><key>CFBundleName</key>")),
    ("resource_byte", flip(C + "Resources/export.xsl", 10)),
    ("resource_deleted", rm(C + "Resources/export.xsl")),
    ("resource_added", add(C + "Resources/extra.xsl", b"x")),
    ("coderesources_byte", flip(SIG + "CodeResources", 200)),
    ("codedirectory_byte", flip(SIG + "CodeDirectory", 150)),
    ("codedirectory_ident_byte", flip(SIG + "CodeDirectory", 0x36)),
    ("cms_signature_byte", flip(SIG + "CodeSignature", 4000)),
    ("cms_signed_attr_byte", flip(SIG + "CodeSignature", 2000)),
    ("requirements_byte", flip(SIG + "CodeRequirements", 100)),
    ("alt_codedirectory_byte", flip(SIG + "CodeRequirements-1", 200)),
    ("signature_deleted", rm(SIG + "CodeSignature")),
    ("codedirectory_deleted", rm(SIG + "CodeDirectory")),
    ("alt_codedirectory_deleted_downgrade", rm(SIG + "CodeRequirements-1")),
]


def verify(d):
    return subprocess.run([B, "verify-strict", d], capture_output=True, text=True).returncode == 0


bad = 0
d = os.path.join(WORK, "control.bundle")
shutil.copytree(SRC, d, symlinks=True)
if not verify(d):
    print("FAIL control: the untouched bundle does not verify")
    bad += 1
for name, fn in CASES:
    d = os.path.join(WORK, name + ".bundle")
    shutil.copytree(SRC, d, symlinks=True)
    fn(d)
    ok = not verify(d)
    print(("rejected " if ok else "ACCEPTED ") + name)
    bad += not ok
sys.exit(1 if bad else 0)
