import base64
import re
import unittest

from helpers import make_masker

SCOPE_CONFLICT = """
[scope]
domains = ["bankxyz.co.id"]
[allow]
domains = ["bankxyz.co.id", "status.bankxyz.co.id"]
"""

SAMPLE = (
    "Target https://api.bankxyz.co.id/v1 and core-banking.internal.bankxyz.co.id\n"
    "Contact Budi Santoso <budi.santoso@bankxyz.co.id>, HP 0812-3456-7890, NIK 3174091503900001\n"
    "Hosts 10.20.30.41 and 10.20.30.42, other 10.20.99.5, local 127.0.0.1\n"
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJidWRpIn0.abcdefghijklmnop\n"
    "password=Hunter2024! card 4111 1111 1111 1111 AKIAABCDEFGHIJKLMNOP ip6 fe80::1ff:fe23:4567:890a\n"
    "BankXYZ runs Proyek Garuda\n"
)
ORIGINALS = [
    "bankxyz.co.id", "core-banking", "Budi Santoso", "budi.santoso", "0812-3456-7890", "3174091503900001",
    "10.20.30.41", "10.20.99.5", "eyJhbGciOiJIUzI1NiJ9", "Hunter2024!", "4111 1111 1111 1111",
    "AKIAABCDEFGHIJKLMNOP", "fe80::1ff:fe23:4567:890a", "BankXYZ", "Proyek Garuda",
]


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.m, self.dir = make_masker()

    def test_no_original_survives_masking(self):
        out = self.m.mask(SAMPLE).text
        for original in ORIGINALS:
            self.assertNotIn(original, out, original)
        self.assertEqual(self.m.verify(out), [])

    def test_roundtrip_restores_everything(self):
        out = self.m.mask(SAMPLE).text
        restored = self.m.unmask(out)
        for original in ["api.bankxyz.co.id", "core-banking.internal.bankxyz.co.id", "budi.santoso@bankxyz.co.id",
                         "10.20.30.41", "10.20.30.42", "Hunter2024!", "AKIAABCDEFGHIJKLMNOP", "Proyek Garuda"]:
            self.assertIn(original, restored, original)

    def test_deterministic_and_idempotent(self):
        a = self.m.mask(SAMPLE).text
        self.assertEqual(a, self.m.mask(SAMPLE).text)
        self.assertEqual(a, self.m.mask(a).text)

    def test_deterministic_across_restart_same_key(self):
        a = self.m.mask(SAMPLE).text
        m2, _ = make_masker(directory=self.dir)
        self.assertEqual(a, m2.mask(SAMPLE).text)

    def test_different_engagement_key_gives_different_tokens(self):
        other, _ = make_masker()
        self.assertNotEqual(self.m.mask(SAMPLE).text, other.mask(SAMPLE).text)

    def test_structure_preserved(self):
        out = self.m.mask("api.bankxyz.co.id x@bankxyz.co.id 10.20.30.41 10.20.30.42 10.21.0.1").text
        dom = re.search(r"d-[0-9a-f]{8}\.masked\.invalid", out).group(0)
        self.assertIn("api." + dom, out)
        self.assertIn("@" + dom, out)
        ips = re.findall(r"\b2\d\d\.\d+\.\d+\.\d+\b", out)
        self.assertEqual(ips[0].rsplit(".", 1)[0], ips[1].rsplit(".", 1)[0])
        self.assertEqual([ips[0].rsplit(".", 1)[1], ips[1].rsplit(".", 1)[1]], ["41", "42"])
        self.assertNotEqual(ips[0].rsplit(".", 1)[0], ips[2].rsplit(".", 1)[0])

    def test_code_and_allowlist_untouched(self):
        text = "Vec::new() std::cout 12:30:45 password = config.db.password token: DB_PASSWORD github.com/o/r 127.0.0.1"
        self.assertEqual(self.m.mask(text).text, text)

    def test_base64_blob_with_scope_data_is_masked(self):
        blob = base64.b64encode(b"internal host core.bankxyz.co.id").decode()
        out = self.m.mask(f"data {blob} end").text
        self.assertNotIn(blob, out)
        self.assertRegex(out, r"BLOB_[0-9a-f]{8}")

    def test_partially_encoded_term_is_still_masked(self):
        out = self.m.mask("host bankxyz%2Eco%2Eid").text
        self.assertNotIn("bankxyz", out.lower())
        self.assertEqual(self.m.verify(out), [])

    def test_verify_catches_encoded_scope_data(self):
        self.assertTrue(self.m.verify("see bankxyz%2Eco%2Eid"))
        self.assertTrue(self.m.verify("see bankxyz&#46;co&#46;id"))

    def test_scope_wins_over_allow(self):
        m, _ = make_masker(SCOPE_CONFLICT)
        out = m.mask("https://vpn.bankxyz.co.id and https://status.bankxyz.co.id").text
        self.assertNotIn("vpn.bankxyz.co.id", out)
        self.assertIn("status.bankxyz.co.id", out)

    def test_unknown_tokens_left_alone(self):
        text = "PERSON_deadbeef 240.9.9.9 d-0000aaaa.masked.invalid"
        self.assertEqual(self.m.unmask(text), text)

    def test_vault_stores_ciphertext_only(self):
        self.m.mask(SAMPLE)
        raw = (self.dir / "vault.db").read_bytes()
        for original in (b"Hunter2024!", b"bankxyz.co.id", b"Budi Santoso"):
            self.assertNotIn(original, raw)


if __name__ == "__main__":
    unittest.main()
