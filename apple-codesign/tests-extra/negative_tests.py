"""Tamper tests for `rcodesign verify-strict` against a real signed app.

    RCODESIGN=/path/to/rcodesign APP=/path/to/Firefox.app python3 negative_tests.py

The pristine app is verified first (it must pass), then each test copies the app,
applies one tampering and requires verification to FAIL with a recognisable message.
"""
import os, shutil, subprocess, sys, tempfile, unittest

RC = os.environ["RCODESIGN"]
APP = os.environ["APP"]
EXE = os.environ.get("EXE", "Contents/MacOS/firefox")           # main executable (relative)
NESTED_BUNDLE = os.environ.get("NESTED_BUNDLE", "Contents/MacOS/plugin-container.app")
NESTED_DYLIB = os.environ.get("NESTED_DYLIB", "Contents/MacOS/libnss3.dylib")
SEALED_RES = os.environ.get("SEALED_RES", "Contents/Resources/omni.ja")
IDENT = os.environ.get("IDENT", "org.mozilla.firefox")


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def run(*args):
    p = subprocess.run([RC, *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def slices(path):
    """(offset, size) of each Mach-O slice (fat or thin)."""
    import struct
    with open(path, "rb") as f:
        head = f.read(4096)
        size = os.fstat(f.fileno()).st_size
    if head[:4] == b"\xca\xfe\xba\xbe":
        n = struct.unpack(">I", head[4:8])[0]
        return [struct.unpack(">II", head[8 + 20 * i + 8:8 + 20 * i + 16]) for i in range(n)]
    return [(0, size)]


def flip_in_code(path):
    """Flip one bit in the middle of every slice's code (all architectures)."""
    for off, size in slices(path):
        flip(path, offset=off + size // 3)


def flip_in_cms(path):
    """Flip a bit inside the CMS blob (not the zero padding after it)."""
    data = read(path)
    pos = data.rindex(b"\xfa\xde\x0b\x01")      # CMS wrapper magic
    length = int.from_bytes(data[pos + 4:pos + 8], "big")
    flip(path, offset=pos + 8 + min(length, 2000) // 2)


def flip(path, offset=None, from_end=None):
    with open(path, "r+b") as f:
        size = os.fstat(f.fileno()).st_size
        pos = size - from_end if from_end is not None else (offset if offset is not None else size // 2)
        f.seek(pos); b = f.read(1); f.seek(pos); f.write(bytes([b[0] ^ 0x01]))


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vbtest-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.app = os.path.join(self.tmp, "App.app")
        shutil.rmtree(self.app, ignore_errors=True)
        subprocess.run(["cp", "-a", APP, self.app], check=True)

    def p(self, rel):
        return os.path.join(self.app, rel)

    def assertFails(self, *needles, args=()):
        code, out = run("verify-strict", self.app, *args)
        self.assertNotEqual(code, 0, f"tampered app was ACCEPTED:\n{out[-800:]}")
        if needles:
            self.assertTrue(any(n in out for n in needles), f"expected one of {needles} in:\n{out[-1200:]}")

    def test_00_pristine_passes(self):
        code, out = run("verify-strict", self.app)
        self.assertEqual(code, 0, out[-1500:])
        self.assertIn("OK", out)

    def test_main_exec_code_flip(self):
        flip_in_code(self.p(EXE)); self.assertFails("digest mismatch", "does not verify")

    def test_nested_dylib_code_flip(self):
        flip_in_code(self.p(NESTED_DYLIB)); self.assertFails("digest mismatch", "does not match", "sealed SHA")

    def test_resource_modified(self):
        flip(self.p(SEALED_RES)); self.assertFails("SHA-256", "SHA-1")

    def test_resource_removed(self):
        os.unlink(self.p(SEALED_RES)); self.assertFails("missing")

    def test_file_added_to_resources(self):
        write(self.p("Contents/Resources/evil.txt"), b"x"); self.assertFails("not sealed")

    def test_file_added_inside_nested_bundle(self):
        os.makedirs(os.path.join(self.p(NESTED_BUNDLE), "Contents/Resources"), exist_ok=True); write(os.path.join(self.p(NESTED_BUNDLE), "Contents/Resources/evil.txt"), b"x")
        self.assertFails("not sealed")

    def test_dylib_added(self):
        shutil.copy(self.p(NESTED_DYLIB), self.p("Contents/MacOS/evil.dylib")); self.assertFails("not sealed")

    def test_info_plist_modified(self):
        with open(self.p("Contents/Info.plist"), "ab") as f:
            f.write(b"\n")
        self.assertFails("Info.plist does not match")

    def test_coderesources_modified(self):
        path = self.p("Contents/_CodeSignature/CodeResources")
        data = read(path); i = data.index(b"<key>files</key>") + 40
        write(path, data[:i] + (b"A" if data[i:i+1] != b"A" else b"B") + data[i+1:])
        self.assertFails("CodeResources does not match")

    def test_nested_replaced_by_other_validly_signed_binary(self):
        victim = os.path.join(self.p(NESTED_BUNDLE), "Contents/MacOS")
        exe = os.path.join(victim, os.listdir(victim)[0])
        shutil.copy(self.p(NESTED_DYLIB), exe)  # validly signed Mach-O, wrong identity
        self.assertFails()

    def test_nested_dylib_replaced_by_unsigned_junk(self):
        write(self.p(NESTED_DYLIB), b"\xcf\xfa\xed\xfe" + b"\0" * 4096); self.assertFails()

    def test_file_replaced_by_symlink(self):
        os.unlink(self.p(SEALED_RES)); os.symlink("/etc/passwd", self.p(SEALED_RES)); self.assertFails("symlink")

    def test_cms_signature_corrupted(self):
        flip_in_cms(self.p(EXE)); self.assertFails()

    def test_code_directory_edit_only_caught_by_cms_binding(self):
        """Edit the identifier inside the CodeDirectory without touching code or hashes.
        Page and slot digests all still match, so only the CMS<->CodeDirectory binding can catch it."""
        path = self.p(EXE)
        data = bytearray(read(path))
        magic = b"\xfa\xde\x0c\x02"
        start = data.index(magic)
        win = bytes(data[start:start + 600]); at = win.index(IDENT.encode())
        data[start + at + len(IDENT) - 1] ^= 0x01
        write(path, data)
        stock_code, stock_out = run("verify", path)
        code, out = run("verify-strict", self.app)
        self.assertNotEqual(code, 0, "CodeDirectory tamper accepted by verify-strict")
        self.assertIn("not bound", out)
        print(f"\n    stock `rcodesign verify` on the same tampered binary: exit {stock_code} -> "
              f"{'ACCEPTED (gap)' if stock_code == 0 else 'rejected'}")

    def test_certificate_expiry_and_future(self):
        self.assertFails("not valid at", args=("--at", "2045-01-01T00:00:00Z"))
        self.assertFails("not valid at", args=("--at", "2001-01-01T00:00:00Z"))

    def test_requirement_wrong_team(self):
        self.assertFails("requirement", args=("-R", 'anchor apple generic and certificate leaf[subject.OU] = "AAAAAAAAAA"'))

    def test_requirement_wrong_identifier(self):
        self.assertFails("requirement", args=("-R", 'identifier "com.evil.app"'))

    def test_requirement_unsupported_syntax_fails_closed(self):
        self.assertFails("not evaluated", args=("-R", "anchor apple"))

    def test_self_signed_resign_rejected(self):
        base = os.path.join(self.tmp, "ss")
        c, o = run("generate-self-signed-certificate", "--person-name", "Evil", "--profile", "developer-id-application",
                   "--pem-filename", base)
        if c != 0:
            self.skipTest(f"could not generate certificate: {o[-300:]}")
        target = self.p(NESTED_DYLIB); out = os.path.join(self.tmp, "resigned.dylib")
        c, o = run("sign", "--pem-file", base + ".crt", "--pem-file", base + ".key", target, out)
        if c != 0 or not os.path.exists(out):
            self.skipTest(f"could not self-sign: {o[-300:]}")
        code, o = run("verify-strict", out)
        self.assertNotEqual(code, 0, o); self.assertIn("Apple root", o)

    def test_adhoc_signed_rejected(self):
        target = self.p(NESTED_DYLIB); out = os.path.join(self.tmp, "adhoc.dylib")
        c, o = run("sign", target, out)
        if c != 0:
            self.skipTest(f"could not ad-hoc sign: {o[-300:]}")
        code, o = run("verify-strict", out)
        self.assertNotEqual(code, 0, o)


if __name__ == "__main__":
    unittest.main(verbosity=2)
