from __future__ import annotations

import unittest

from lurith.safe_fetch import FetchError, validate_public_url


class SafeFetchTests(unittest.TestCase):
    def test_public_urls_are_allowed(self) -> None:
        validate_public_url("https://example.com/source.lua")
        validate_public_url("http://93.184.216.34/source.lua")

    def test_local_and_private_urls_are_blocked(self) -> None:
        blocked = [
            "http://localhost/x.lua",
            "http://127.0.0.1/x.lua",
            "http://10.0.0.1/x.lua",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/x.lua",
            "file:///etc/passwd",
            "https://example.com:8443/x.lua",
        ]
        for url in blocked:
            with self.subTest(url=url), self.assertRaises(FetchError):
                validate_public_url(url)

    def test_credentials_are_blocked(self) -> None:
        with self.assertRaises(FetchError):
            validate_public_url("https://user:pass@example.com/x.lua")


if __name__ == "__main__":
    unittest.main()
