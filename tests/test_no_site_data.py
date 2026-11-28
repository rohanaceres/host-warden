"""The repository is public: nothing site-specific or secret may be committed."""
import hashlib
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import scan_forbidden as scan  # noqa: E402


class Repository(unittest.TestCase):
    def test_tracked_files_are_clean(self):
        try:
            files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("not a git checkout")
        plain, hashed = scan.denylist()
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            self.assertEqual(scan.scan_files(files, plain, hashed), 0)
        finally:
            os.chdir(cwd)


class Scanner(unittest.TestCase):
    """The bad samples are assembled at run time so this file stays clean itself."""

    def rules(self, text, plain=(), hashed=()):
        return {rule for _, rule in scan.scan_text(text, plain, hashed)}

    def test_catches_site_data(self):
        samples = {
            "email": "mail " + "someone" + "@" + "gmail" + ".com",
            "phone": "call +55" + "21999990000",
            "ipv4": "host 192" + ".168.0.9",
            "home-path": "/Us" + "ers/alice/thing",
            "domain": "board." + "my-site" + ".dev",
            "github-token": "gh" + "p_" + "a" * 36,
            "jwt": "ey" + "J" + "a" * 12 + ".ey" + "J" + "b" * 12,
            "private-key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            "assigned-secret": "pass" + "word = '" + "hunter22hunter" + "'",
        }
        for rule, text in samples.items():
            self.assertIn(rule, self.rules(text), rule)

    def test_allows_placeholders(self):
        for text in ("ops@example.com", "+10000000000", "127.0.0.1", "192.0.2.10", "/Users/example/x",
                     "https://api.osv.dev/v1/query", "version 2026.11.2", "openjdk 300.1.2.3"):
            self.assertEqual(self.rules(text), set(), text)

    def test_private_words_plain_and_hashed(self):
        word = "zebra" + "crossing"
        self.assertEqual(self.rules("about " + word.upper(), plain=[word]), {"denylist"})
        digest = hashlib.sha256(word.encode()).hexdigest()
        self.assertEqual(self.rules("the " + word + " page", hashed={digest}), {"denylist"})
        self.assertEqual(self.rules("the zebra page", hashed={digest}), set())


if __name__ == "__main__":
    unittest.main()
