"""Unit tests for Engine 1: 4-Phase Long-Con FSM."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.engines.fsm_4phase import analyze_thread

SAMPLES_PATH = Path(__file__).resolve().parents[2] / "samples" / "demo_chats.json"


class FSM4PhaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.demo_data = json.loads(SAMPLES_PATH.read_text(encoding="utf-8"))

    def test_legit_mentor_does_not_trigger_false_positive(self) -> None:
        thread = self.demo_data["legit_mentor_thread"]
        res = analyze_thread(
            thread["messages"],
            mentor_alias=thread["mentor_alias"],
            gemini_api_key="",
        )
        self.assertEqual(res["verdict"], "SAFE")
        self.assertFalse(res["pivot_detected"])
        self.assertLessEqual(res["current_phase"], 2)
        self.assertLess(res["risk_score"], 35)

    def test_longcon_phase4_pivot_detected_with_value_ratio(self) -> None:
        thread = self.demo_data["longcon_pivot_thread"]
        res = analyze_thread(
            thread["messages"],
            mentor_alias=thread["mentor_alias"],
            gemini_api_key="",
        )
        self.assertEqual(res["verdict"], "DANGER")
        self.assertTrue(res["pivot_detected"])
        self.assertEqual(res["current_phase"], 4)
        self.assertGreaterEqual(res["risk_score"], 85)
        self.assertEqual(res["value_ratio"], 37.5)
        self.assertGreaterEqual(len(res["counter_questions"]), 3)


if __name__ == "__main__":
    unittest.main()
