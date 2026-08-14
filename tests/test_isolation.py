from __future__ import annotations

import unittest

from lurith.isolation import JobProcessError, run_isolated_obfuscation


class IsolationTests(unittest.TestCase):
    def test_job_runs_in_child_process(self) -> None:
        result = run_isolated_obfuscation(
            'local message="hello world"\nreturn message\n',
            "high",
            "lua51",
            timeout_seconds=10,
            memory_mb=512,
        )
        self.assertGreater(result.output_bytes, result.input_bytes)
        self.assertTrue(result.syntax_validated)

    def test_vm_family_reaches_child_process(self) -> None:
        result = run_isolated_obfuscation(
            "--@lurith-vm\nlocal function value(x) return x+1 end\nreturn value(2)",
            "high",
            "lua51",
            timeout_seconds=10,
            memory_mb=512,
            vm_family="packed",
        )
        self.assertEqual("packed", result.vm_family)
        self.assertIn("family:packed/execution:inline/bucket/", result.vm_profile or "")

    def test_child_error_is_returned_without_crashing_parent(self) -> None:
        with self.assertRaises(JobProcessError):
            run_isolated_obfuscation(
                "local value =\n",
                "high",
                "lua51",
                timeout_seconds=10,
                memory_mb=512,
            )


if __name__ == "__main__":
    unittest.main()
