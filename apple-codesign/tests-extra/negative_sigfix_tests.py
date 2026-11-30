"""Tests for two verifier gaps found on real recipes, plus tamper tests proving they did not weaken anything.

    RCODESIGN=/path/to/rcodesign PLUGIN=/path/to/OmniGraffle.app/Contents/PlugIns/NibImport.plugin \
        python3 negative_sigfix_tests.py

PLUGIN is a code bundle from OmniGraffle 6.6.2 whose CMS signature has a signing-time attribute encoded as the
UTCTime `170104212560Z` (seconds = 60; Apple's tools accept it). Gap 1: that used to make the whole signature
unparseable. Gap 2: requirements of the form `certificate leaf = H"<sha1>"` were a parse error.
"""
import os, shutil, subprocess, tempfile, unittest

RC = os.environ["RCODESIGN"]
PLUGIN = os.environ["PLUGIN"]
LEAF_SHA1 = os.environ.get("LEAF_SHA1", "26fe998f5ff3bad1beeac952a233231d4e5ad523")  # Omni Group Developer ID cert
EXE = os.environ.get("PLUGIN_EXE", "Contents/MacOS/NibImport")
LEAP = b"\x17\x0d170104212560Z"


def run(*args):
    p = subprocess.run([RC, *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="sigfix-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.b = os.path.join(self.tmp, "NibImport.plugin")
        shutil.rmtree(self.b, ignore_errors=True)
        subprocess.run(["cp", "-a", PLUGIN, self.b], check=True)
        self.exe = os.path.join(self.b, EXE)

    def patch(self, new):
        with open(self.exe, "rb") as f:
            data = f.read()
        self.assertEqual(data.count(LEAP), 1, "fixture lacks the seconds=60 signing time")
        assert len(new) == len(LEAP)
        with open(self.exe, "wb") as f:
            f.write(data.replace(LEAP, new))

    def fails(self, *args, needle=None):
        code, out = run("verify-strict", self.b, *args)
        self.assertNotEqual(code, 0, out)
        self.assertNotIn("main executable not found", out)   # not failing for an unrelated test-setup reason
        if needle:
            self.assertIn(needle, out)
        return out

    def test_00_leap_second_signing_time_accepted(self):
        code, out = run("verify-strict", self.b)
        self.assertEqual(code, 0, out)

    # --- the tolerance must not turn into "ignore the signing time" ---
    def test_signing_time_edited_to_59_is_rejected(self):
        self.patch(b"\x17\x0d170104212559Z")   # signed bytes changed => CMS signature must fail
        self.fails(needle="signature")

    def test_signing_time_other_digit_edited_is_rejected(self):
        self.patch(b"\x17\x0d170104212660Z")
        self.fails()

    def test_seconds_61_still_a_parse_error(self):
        self.patch(b"\x17\x0d170104212561Z")
        self.fails(needle="year month day")

    def test_month_13_still_a_parse_error(self):
        self.patch(b"\x17\x0d171304212560Z")
        self.fails(needle="year month day")

    # --- certificate hash requirements ---
    def test_leaf_hash_requirement_satisfied(self):
        code, out = run("verify-strict", self.b, "-R", f'certificate leaf = H"{LEAF_SHA1}"')
        self.assertEqual(code, 0, out)
        self.assertIn("requirement satisfied", out)

    def test_leaf_hash_requirement_wrong_hash(self):
        wrong = LEAF_SHA1[:-1] + ("0" if LEAF_SHA1[-1] != "0" else "1")
        self.fails("-R", f'certificate leaf = H"{wrong}"', needle="requirement NOT satisfied")

    def test_root_hash_alternative_does_not_rescue_a_failed_clause(self):
        self.fails("-R", f'identifier "wrong.id" and certificate leaf = H"{LEAF_SHA1}"')
        self.fails("-R", f'identifier "wrong.id" or certificate root = H"{LEAF_SHA1}"')  # root is Apple's, not the Omni leaf

    def test_malformed_hash_fails_closed(self):
        for r in (f'certificate leaf = "{LEAF_SHA1}"', f'certificate leaf = H"{LEAF_SHA1[:-2]}"',
                  f'certificate leaf != H"{LEAF_SHA1}"', 'certificate leaf = H"zz"'):
            self.fails("-R", r)

    # --- a "package" that is really an HTML page (Sassafras K2Client's dead download URL) ---
    def test_html_named_pkg_is_rejected_with_a_clear_message(self):
        p = os.path.join(self.tmp, "K2Client.pkg")
        with open(p, "wb") as f:
            f.write(b"<!doctype html><html lang=en-US><head><title>Not found</title>")
        code, out = run("verify-strict", p)
        self.assertNotEqual(code, 0, out)
        self.assertIn("not a flat installer package", out)
        self.assertIn("HTML page", out)


if __name__ == "__main__":
    unittest.main()
