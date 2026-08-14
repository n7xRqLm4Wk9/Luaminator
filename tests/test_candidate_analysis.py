from __future__ import annotations

import unittest

from lurith.candidate_analysis import analyze_candidate
from lurith.syntax import require_valid_syntax


def function_body(source: str):
    tree = require_valid_syntax(source, "lua51")
    function = next(node for node in tree.root_node.named_children if node.type == "function_declaration")
    return function.child_by_field_name("body")


class CandidateAnalysisTests(unittest.TestCase):
    def test_loops_and_branches_increase_protection_score(self) -> None:
        simple = analyze_candidate(function_body("local function f(a) return a + 1 end"))
        complex_score = analyze_candidate(
            function_body("local function f(a) local x=0; while x<a do x=x+1 end; if x>2 then x=x+3 end; return x end")
        )
        self.assertGreater(complex_score.protection_score, simple.protection_score)
        self.assertGreater(complex_score.loops, simple.loops)

    def test_call_heavy_function_has_higher_estimated_overhead(self) -> None:
        scalar = analyze_candidate(function_body("local function f(a) local x=a+1; return x end"))
        calls = analyze_candidate(
            function_body("local function f(a) local x=math.abs(a); print(x); warn(x); return tostring(x) end")
        )
        self.assertGreater(calls.estimated_overhead, scalar.estimated_overhead)
        self.assertGreater(calls.calls, scalar.calls)

    def test_eligibility_requires_both_value_and_overhead_limits(self) -> None:
        score = analyze_candidate(function_body("local function f(a) local x=0; for i=1,a do x=x+i end; return x end"))
        self.assertTrue(score.eligible(1, 1000))
        self.assertFalse(score.eligible(score.protection_score + 1, 1000))
        self.assertFalse(score.eligible(1, score.estimated_overhead - 1))


if __name__ == "__main__":
    unittest.main()
