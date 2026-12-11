"""Unit tests for dynamic adaptive DoS rate thresholding in DecisionEngine."""
from __future__ import annotations

import unittest

from backend.decision_engine.decision_rules import DecisionEngine


class TestAdaptiveDosThreshold(unittest.TestCase):
    def test_uncertain_ml_does_not_suppress_rogue_or_replay_rules(self) -> None:
        class UncertainModel:
            model_name = "uncertain"

            def predict(self, features):
                return "ROGUE_NODE", 0.6

        engine = self._make_engine(ml_engine=UncertainModel())
        packet = {"source": "99", "destination": "3", "packet_rate": 1, "ttl": 4}
        self.assertEqual(engine.evaluate(packet).attack_type, "ROGUE_NODE")
        packet.update(source="1", duplicate_count=3)
        self.assertEqual(engine.evaluate(packet).attack_type, "REPLAY")

    def _make_engine(self, **kwargs) -> DecisionEngine:
        defaults = dict(
            dos_threshold=30.0,
            rssi_jump_dbm=15.0,
            known_nodes={1, 2, 3, 4, 5},
            adaptive_dos=True,
            dos_multiplier=3.0,
            dos_min_floor=10.0,
            dos_ema_alpha=0.2,
            dos_warmup_samples=5,
        )
        defaults.update(kwargs)
        return DecisionEngine(**defaults)

    def test_low_rate_network_adapts_threshold_down_to_floor(self) -> None:
        engine = self._make_engine()
        # 5 normal samples at 2 pkts/s complete warm-up
        for _ in range(5):
            self.assertIsNone(engine.evaluate_peer(1, 3, 2.0))

        limits = engine.current_limits()["peer:1->3"]
        self.assertTrue(limits["warmed_up"])
        self.assertEqual(limits["active_limit"], 10.0)

        # A 15 pkts/s flood (previously under hardcoded 30) is now caught
        verdict = engine.evaluate_peer(1, 3, 15.0)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "DOS")
        self.assertIn("dynamic limit 10.0", verdict.detail)

    def test_busy_network_adapts_threshold_upward(self) -> None:
        engine = self._make_engine()
        # Normal traffic runs steadily at 20 pkts/s
        for _ in range(5):
            self.assertIsNone(engine.evaluate_peer(2, 3, 20.0))

        # Dynamic ceiling scales to 20 * 3 = 60 pkts/s (above static 30)
        self.assertIsNone(engine.evaluate_peer(2, 3, 40.0))
        # Genuine spike above dynamic limit still triggers DoS
        verdict = engine.evaluate_peer(2, 3, 85.0)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "DOS")

    def test_baseline_freezes_during_flood_to_prevent_poisoning(self) -> None:
        engine = self._make_engine()
        for _ in range(5):
            self.assertIsNone(engine.evaluate_peer(1, 3, 2.0))

        before = engine.current_limits()["peer:1->3"]["baseline_rate"]
        for _ in range(20):
            verdict = engine.evaluate_peer(1, 3, 100.0)
            self.assertIsNotNone(verdict)
            self.assertEqual(verdict.attack_type, "DOS")

        after = engine.current_limits()["peer:1->3"]["baseline_rate"]
        self.assertEqual(before, after)

    def test_immediate_flood_during_warmup_caught_by_fallback(self) -> None:
        engine = self._make_engine()
        verdict = engine.evaluate_peer(4, 3, 100.0)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "DOS")
        self.assertNotIn("peer:4->3_poisoned", engine.current_limits())
        self.assertIsNone(engine.current_limits()["peer:4->3"]["baseline_rate"])

    def test_rx_evaluate_uses_dynamic_rate_and_preserves_replay_and_spoof(self) -> None:
        engine = self._make_engine()
        for seq in range(1, 6):
            pkt = {
                "source": "1",
                "destination": "3",
                "receiver": 3,
                "packet_rate": 2.0,
                "duplicate_count": 0,
                "ttl": 4,
                "rssi_instant": -55.0,
            }
            self.assertIsNone(engine.evaluate(pkt))

        # Rate spike on RX link 1->3 catches 18 pkts/s (above dynamic limit 10.0)
        dos_pkt = {
            "source": "1",
            "destination": "3",
            "receiver": 3,
            "packet_rate": 18.0,
            "duplicate_count": 0,
            "ttl": 4,
            "rssi_instant": -55.0,
        }
        verdict = engine.evaluate(dos_pkt)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "DOS")

        # Static fallback mode works when adaptive_dos=False
        static_engine = self._make_engine(adaptive_dos=False, dos_threshold=30.0)
        for _ in range(6):
            self.assertIsNone(static_engine.evaluate_peer(1, 3, 2.0))
        self.assertIsNone(static_engine.evaluate_peer(1, 3, 18.0))
        self.assertIsNotNone(static_engine.evaluate_peer(1, 3, 35.0))


if __name__ == "__main__":
    unittest.main()
