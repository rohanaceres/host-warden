import unittest

from host_warden.util import newer, version_key


class Versions(unittest.TestCase):
    def test_ordering(self):
        self.assertTrue(newer("1.0.1", "1.0"))
        self.assertTrue(newer("v2.10.0", "2.9.9"))
        self.assertTrue(newer("1.0.0", "1.0.0-rc1"))
        self.assertFalse(newer("1.0", "1.0.0"))
        self.assertEqual(sorted(["13.0.0", "12.2.1", "13.0.0rc1", "9"], key=version_key)[-1], "13.0.0")


if __name__ == "__main__":
    unittest.main()
