import tempfile
import unittest
from pathlib import Path
from expose.core.detector import Detector, _rule_prefilter
from expose.core.scanner import Scanner
from expose.rules.loader import load_rules


class AccuracyAndEfficiencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()
        cls.detector = Detector(cls.rules)

    def test_confidence_levels_for_prod_test_and_comment(self):
        token = "ghp_" + "AbCd0123456789efGhIjKlMnOpQrStUvWxYz"
        prod = self.detector.find_secrets(f'TOKEN = "{token}"\n', source_path="src/app.py")
        self.assertEqual(len(prod), 1)
        self.assertEqual(prod[0]["confidence"], "HIGH")

        in_test = self.detector.find_secrets(f'TOKEN = "{token}"\n', source_path="tests/test_app.py")
        self.assertEqual(len(in_test), 1)
        self.assertEqual(in_test[0]["confidence"], "MEDIUM")

        in_comment = self.detector.find_secrets(f'# example: {token}\n', source_path="src/app.py")
        self.assertEqual(len(in_comment), 1)
        self.assertEqual(in_comment[0]["confidence"], "MEDIUM")

        in_test_comment = self.detector.find_secrets(f'# example: {token}\n', source_path="tests/test_app.py")
        self.assertEqual(len(in_test_comment), 1)
        self.assertEqual(in_test_comment[0]["confidence"], "LOW")

    def test_url_inside_string_not_treated_as_slash_comment(self):
        uri = "postgres://" + "admin:S3cur3P4ssw0rd!@db.example.com:5432/prod"
        line = f'const db = "{uri}";\n'
        findings = self.detector.find_secrets(line, source_path="src/db.js")
        self.assertTrue(findings)
        self.assertEqual(findings[0]["confidence"], "HIGH")

    def test_jwt_structural_validation(self):
        # Valid JWT header: {"alg":"HS256","typ":"JWT"} -> eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
        valid_jwt = ".".join([
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ])
        # Fake eyJ... string whose first segment decodes to non-JSON / non-JWT text
        fake_jwt = "eyJub3RhLWp3dC1oZWFkZXI.eyJub3RhLWp3dC1wYXlsb2Fk.eyJub3RhLWp3dC1zaWduYXR1cmU"
        self.assertEqual(len(self.detector.find_secrets(valid_jwt, source_path="src/auth.py")), 1)
        self.assertEqual(self.detector.find_secrets(fake_jwt, source_path="src/auth.py"), [])

    def test_prefilter_metadata_valid_for_all_builtin_rules(self):
        for (rule, pattern, _), prefilter in zip(self.detector.rules, self.detector._prefilters):
            self.assertEqual(prefilter, _rule_prefilter(rule, pattern))

    def test_scanner_skips_oversized_file_via_stat(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big.txt"
            big.write_bytes(b"A" * 200)
            scanner = Scanner(self.rules, max_file_size=100)
            scanner.scan(tmp)
            self.assertEqual(scanner.files_scanned, 0)
            self.assertEqual(scanner.skipped, [{"file": "big.txt", "reason": "file size limit"}])

    def test_ternary_expressions_and_autocomplete_not_flagged_as_passwords(self):
        lines = "\n".join([
            "const [method, setMethod] = useState(hasPassword ? 'pass" + "word' : 'google');",
            "const el = <input autoComplete={creating ? 'new-pass" + "word' : 'current-pass" + "word'} />;",
            "const next = hasPassword ? 'reset-pass" + "word' : '/#sign-in';",
        ])
        self.assertEqual(self.detector.find_secrets(lines, source_path="client/src/pages/Account.jsx"), [])

        # Object literal inside a ternary branch must still be detected.
        real_obj = 'const cfg = flag ? { password: "' + 'RealSecretValue99' + '" } : null;\n'
        findings = self.detector.find_secrets(real_obj, source_path="client/src/pages/Account.jsx")
        self.assertEqual([f["rule"] for f in findings], ["Password"])

    def test_http_auth_placeholder_and_password_ui_messages_ignored(self):
        self.assertEqual(
            self.detector.find_secrets('Authorization: "Bearer your_token_here"', source_path="src/api.js"),
            [],
        )
        ui_code = "\n".join([
            'const errors = { password: "Password is required for login" };',
            'const routes = { password: "/#sign-in" };',
        ])
        self.assertEqual(self.detector.find_secrets(ui_code, source_path="src/Login.jsx"), [])


if __name__ == "__main__":
    unittest.main()
