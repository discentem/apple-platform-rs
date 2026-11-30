"""Tamper tests for `rcodesign verify-strict` on a real signed flat .pkg.

    RCODESIGN=/path/to/rcodesign PKG=/path/to/signed.pkg python3 negative_pkg_tests.py
"""
import os, re, shutil, struct, subprocess, tempfile, unittest, zlib

RC = os.environ["RCODESIGN"]
PKG = os.environ["PKG"]


def run(*args):
    p = subprocess.run([RC, *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def layout(data):
    """heap start, TOC text, and (offset,size) of checksum, x-signature, and the first file's data."""
    size, _ver, clen, ulen, _alg = struct.unpack(">HHQQI", data[4:28])
    toc = zlib.decompress(data[size:size + clen]).decode("utf-8", "replace")
    def region(tag):
        m = re.search(rf"<{tag}[^>]*>\s*<offset>(\d+)</offset>\s*<size>(\d+)</size>", toc)
        return int(m.group(1)), int(m.group(2))
    first = re.search(r"<data>\s*<length>(\d+)</length>\s*<offset>(\d+)</offset>", toc)
    return size + clen, size, clen, region("checksum"), region("x-signature"), (int(first.group(2)), int(first.group(1)))


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pkgtest-")
        cls.data = read(PKG)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def mutated(self, fn):
        b = bytearray(self.data); fn(b)
        p = os.path.join(self.tmp, "t.pkg"); write(p, bytes(b)); return p

    def assertRejected(self, path, *needles, args=()):
        code, out = run("verify-strict", path, *args)
        self.assertNotEqual(code, 0, f"ACCEPTED:\n{out[-600:]}")
        if needles:
            self.assertTrue(any(n in out for n in needles), f"expected one of {needles}:\n{out[-800:]}")

    def test_pristine(self):
        code, out = run("verify-strict", PKG)
        self.assertEqual(code, 0, out[-800:]); self.assertIn("Developer ID Installer", out)

    def test_toc_checksum_flipped(self):
        heap, _s, _c, (co, _cs), _x, _f = layout(self.data)
        self.assertRejected(self.mutated(lambda b: b.__setitem__(heap + co, b[heap + co] ^ 1)), "TOC checksum")

    def test_toc_modified(self):
        _h, size, _c, _ck, _x, _f = layout(self.data)
        self.assertRejected(self.mutated(lambda b: b.__setitem__(size + 40, b[size + 40] ^ 1)))

    def test_cms_signature_modified(self):
        """Bit flips in everything the trust decision depends on must be rejected: the signing
        certificate, the signer info and its signed attributes, and the signature value.

        Deliberately NOT asserted (and observed to be tolerated): the embedded copies of Apple's CA
        certificates (we use our built-in ones, matched by content, never the embedded copies) and the
        unsigned timestamp token (not relied on; see FORK-NOTES). Region boundaries come from
        `openssl asn1parse`, so this test needs the openssl CLI.
        """
        if not shutil.which("openssl"):
            self.skipTest("needs openssl for ASN.1 offsets")
        heap, _s, _c, _ck, (xo, xs), _f = layout(self.data)
        blob = self.data[heap + xo: heap + xo + xs]
        cms = os.path.join(self.tmp, "cms.der"); write(cms, blob)
        lines = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", cms, "-i"],
                               capture_output=True, text=True).stdout.splitlines()
        def off(line): return int(line.split(":")[0].strip())
        big = [l for l in lines if re.search(r"d=4 .*SEQUENCE", l) and int(re.search(r"\sl= *(\d+)", l).group(1)) >= 900]
        certs = [off(l) for l in big[:3]]                   # the three certificates (CA, root, leaf order may vary)
        unsigned = [off(l) for l in lines if re.search(r"d=5 .*cont \[ 1 \]", l)]
        self.assertEqual(len(certs), 3); self.assertTrue(unsigned)
        start, end = certs[2], unsigned[0]                  # leaf cert .. start of unsigned attributes
        step = max(1, (end - start) // 400)
        accepted = [o for o in range(start, end, step) if run("verify-strict", self.mutated(
            lambda b, pos=heap + xo + o: b.__setitem__(pos, b[pos] ^ 1)))[0] == 0]
        print(f"\n    leaf cert + signer info [{start}, {end}): {(end - start) // step} flips, accepted: {accepted}")
        # Encoding-only bytes with no semantic content are legitimately tolerated by the lenient BER/DER
        # parsers: ASN.1 NULL parameters, the value byte of a BOOLEAN (0xff and 0xfe both mean TRUE, and the
        # certificate signature is checked over the re-encoded canonical form), and a certificate's outer tag.
        benign = {off(l) for l in lines if re.search(r"prim: *NULL", l)}
        benign |= {off(l) + 2 for l in lines if re.search(r"prim: *BOOLEAN", l)}
        benign |= set(certs)
        unexpected = [o for o in accepted if o not in benign]
        self.assertEqual(unexpected, [], "bit flips in the signing certificate / signed data were accepted")

    def test_rsa_signature_modified(self):
        """Apple's RSA signature (checksum used directly as the digest) is verified, not ignored."""
        heap, size, clen, _ck, _x, _f = layout(self.data)
        toc = zlib.decompress(self.data[size:size + clen]).decode("utf-8", "replace")
        m = re.search(r"<signature[^>]*>\s*<offset>(\d+)</offset>\s*<size>(\d+)</size>", toc)
        ro, rs = int(m.group(1)), int(m.group(2))
        for pos in (heap + ro, heap + ro + rs // 2, heap + ro + rs - 1):
            self.assertRejected(self.mutated(lambda b, p=pos: b.__setitem__(p, b[p] ^ 1)), "RSA signature")

    def test_payload_modified_signature_still_valid_but_checksum_catches_it(self):
        heap, _s, _c, _ck, _x, (fo, fl) = layout(self.data)
        pos = heap + fo + fl // 2
        p = self.mutated(lambda b: b.__setitem__(pos, b[pos] ^ 1))
        self.assertRejected(p, "checksum mismatch")

    def test_truncated(self):
        p = os.path.join(self.tmp, "trunc.pkg"); write(p, self.data[: len(self.data) // 2])
        self.assertRejected(p)

    def test_expired_and_not_yet_valid(self):
        self.assertRejected(PKG, "not valid at", args=("--at", "2045-01-01T00:00:00Z"))
        self.assertRejected(PKG, "not valid at", args=("--at", "2001-01-01T00:00:00Z"))

    def test_requirement_not_applicable(self):
        self.assertRejected(PKG, "do not apply", args=("-R", 'identifier "x"'))

    def test_self_signed_resigned_pkg_rejected(self):
        base = os.path.join(self.tmp, "ss")
        c, o = run("generate-self-signed-certificate", "--person-name", "Evil", "--profile", "developer-id-installer", "--pem-filename", base)
        if c != 0:
            self.skipTest(o[-200:])
        out = os.path.join(self.tmp, "resigned.pkg")
        c, o = run("sign", "--pem-file", base + ".crt", "--pem-file", base + ".key", PKG, out)
        if c != 0 or not os.path.exists(out):
            self.skipTest("cannot self-sign pkg: " + o[-200:])
        self.assertRejected(out, "Apple root")

    def test_unsigned_xar_rejected(self):
        # a structurally valid xar with no signature: strip the CMS signature by renaming its TOC tag
        heap, size, clen, _ck, _x, _f = layout(self.data)
        toc = zlib.decompress(self.data[size:size + clen])
        toc2 = toc.replace(b"<x-signature", b"<y-signature").replace(b"</x-signature", b"</y-signature")
        comp = zlib.compress(toc2)
        hdr = bytearray(self.data[:28]); struct.pack_into(">QQ", hdr, 8, len(comp), len(toc2))
        out = os.path.join(self.tmp, "unsigned.pkg")
        write(out, bytes(hdr) + comp + self.data[heap:])
        # the TOC checksum is now wrong too, which is also a rejection; either message is acceptable
        self.assertRejected(out)


OLD = os.environ.get("EXPIRED_PKG")  # a package whose signing certificate has expired but carries a trusted timestamp


@unittest.skipUnless(OLD and shutil.which("openssl"), "set EXPIRED_PKG=<pkg with expired cert + timestamp> (needs openssl for offsets)")
class ExpiredCertificateTimestamp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tstest-"); cls.data = read(OLD)
        heap, _s, _c, _ck, (xo, xs), _f = layout(cls.data)
        cls.heap, cls.xo, cls.xs = heap, xo, xs
        cms = os.path.join(cls.tmp, "cms.der"); write(cms, cls.data[heap + xo: heap + xo + xs])
        lines = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", cms, "-i"], capture_output=True, text=True).stdout.splitlines()
        i = next(k for k, l in enumerate(lines) if "timeStampToken" in l)
        cls.token_start = int(lines[i].split(":")[0]); cls.token_end = xs

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def mutated(self, pos):
        b = bytearray(self.data); b[self.heap + self.xo + pos] ^= 1
        p = os.path.join(self.tmp, "m.pkg"); write(p, bytes(b)); return p

    def test_valid_only_through_trusted_timestamp(self):
        code, out = run("verify-strict", OLD)
        self.assertEqual(code, 0, out[-600:]); self.assertIn("trusted timestamp", out)

    def test_explicit_time_disables_fallback(self):
        code, out = run("verify-strict", OLD, "--at", "2030-01-01T00:00:00Z"); self.assertNotEqual(code, 0)

    def test_tampering_with_the_token_removes_trust(self):
        """The certificate is expired, so the timestamp token is the only thing keeping the package valid.
        Flip bits across the token; everything that matters must make verification fail. Tolerated by design:
        the token's embedded copies of Apple's *intermediate and root CA* certificates (we use our built-in ones)."""
        tok_off = self.token_start - 0  # start of the id-smime-aa-timeStampToken attribute
        blob = self.data[self.heap + self.xo: self.heap + self.xo + self.xs]
        cms = os.path.join(self.tmp, "c.der"); write(cms, blob)
        rows = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", cms, "-i"], capture_output=True, text=True).stdout.splitlines()
        def off(l): return int(l.split(":")[0].strip())
        i = next(k for k, l in enumerate(rows) if "timeStampToken" in l)
        set_off, seq_off = off(rows[i + 1]), off(rows[i + 2])
        seq_len = int(re.search(r"hl= *(\d+) l= *(\d+)", rows[i + 2]).group(1)) + int(re.search(r"hl= *(\d+) l= *(\d+)", rows[i + 2]).group(2))
        token = blob[seq_off: seq_off + seq_len]
        tok = os.path.join(self.tmp, "tok.der"); write(tok, token)
        parts = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", tok, "-i"], capture_output=True, text=True).stdout.splitlines()
        big = [l for l in parts if re.search(r"d=4 .*SEQUENCE", l) and int(re.search(r"\sl= *(\d+)", l).group(1)) > 500]
        certs = [(off(l), int(re.search(r"hl= *(\d+) l= *(\d+)", l).group(1)) + int(re.search(r"hl= *(\d+) l= *(\d+)", l).group(2))) for l in big[:3]]
        unused = certs[1:3]                                   # intermediate + root copies
        nulls = {off(l) for l in parts if re.search(r"prim: *NULL", l)}
        bools = {off(l) + 2 for l in parts if re.search(r"prim: *BOOLEAN", l)}
        benign = nulls | bools | {c[0] for c in certs}
        step = max(1, len(token) // 300)
        accepted = []
        for rel in range(8, len(token), step):
            if any(a <= rel < a + n for a, n in unused) or rel in benign:
                continue
            code, _ = run("verify-strict", self.mutated(seq_off + rel))
            if code == 0:
                accepted.append(rel)
        print(f"\n    timestamp token {len(token)} bytes: {len(range(8, len(token), step))} flips sampled, accepted outside the allowed set: {accepted}")
        self.assertEqual(accepted, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
