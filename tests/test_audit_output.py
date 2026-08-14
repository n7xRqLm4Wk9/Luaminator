from __future__ import annotations

import unittest

from audit_output import audit_source
from lurith import Obfuscator


class OutputAuditTests(unittest.TestCase):
    def test_known_fingerprints_fail_audit(self) -> None:
        report = audit_source('error("invalid function bytecode") --@lurith-vm')
        self.assertTrue(report.failed)
        self.assertIn("invalid function bytecode", report.stable_fingerprints)

    def test_current_output_has_no_known_runtime_fingerprints(self) -> None:
        source = """--@lurith-vm
local function calculate(value)
    local total = value + 1
    return total
end
return calculate(2)
"""
        result = Obfuscator("very-high", "lua51", seed=12).obfuscate(source)
        report = audit_source(result.source)
        self.assertTrue(report.watermark_present)
        self.assertFalse(report.failed, report.stable_fingerprints)
        self.assertGreater(report.token_count, 0)
        self.assertEqual(64, len(report.normalized_token_sha256))
        self.assertGreater(report.unique_identifier_count, 0)


if __name__ == "__main__":
    unittest.main()
