"""Intrusion Detection engine combining adaptive thresholds and trained ML models.

Evaluates rolling link telemetry (`evaluate`) using a trained scikit-learn
classifier when provided, falling back cleanly to adaptive rate/replay/RSSI
thresholds. `evaluate_peer` handles 1-second per-peer TELEMETRY summaries.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol


class MLClassifier(Protocol):
    model_name: str

    def predict(self, features: dict[str, float]) -> tuple[str, float]: ...


@dataclass
class Verdict:
    node_id: str
    attack_type: str
    confidence: Optional[float]   # None when the verdict comes from a device that reports no score
    detail: str


@dataclass
class _RateState:
    baseline: Optional[float] = None
    samples: int = 0


class DecisionEngine:
    def __init__(self, dos_threshold: float, rssi_jump_dbm: float, known_nodes: set[int],
                 replay_dup_threshold: int = 3, initial_ttl: int = 4,
                 adaptive_dos: bool = True, dos_multiplier: float = 3.0,
                 dos_min_floor: float = 10.0, dos_ema_alpha: float = 0.15,
                 dos_warmup_samples: int = 5,
                 ml_engine: Optional[MLClassifier] = None,
                 ml_confidence_threshold: float = 0.70):
        self.dos_threshold = dos_threshold
        self.rssi_jump_dbm = rssi_jump_dbm
        self.known_nodes = known_nodes
        self.replay_dup_threshold = replay_dup_threshold
        self.initial_ttl = initial_ttl
        self.adaptive_dos = adaptive_dos
        self.dos_multiplier = max(1.0, dos_multiplier)
        self.dos_min_floor = max(1.0, dos_min_floor)
        self.dos_ema_alpha = min(1.0, max(0.01, dos_ema_alpha))
        self.dos_warmup_samples = max(1, dos_warmup_samples)
        self.ml_engine = ml_engine
        self.ml_confidence_threshold = ml_confidence_threshold
        self._rssi_baseline: dict[str, float] = {}
        self._rate_baselines: dict[str, _RateState] = {}

    def _active_rate_limit(self, state: _RateState) -> float:
        """Use the fallback threshold during warm-up, then scale with the ongoing EMA."""
        if not self.adaptive_dos or state.samples < self.dos_warmup_samples or state.baseline is None:
            return self.dos_threshold
        return max(self.dos_min_floor, state.baseline * self.dos_multiplier)

    def _update_rate_baseline(self, state: _RateState, rate: float) -> None:
        state.samples += 1
        if state.baseline is None:
            state.baseline = float(rate)
        else:
            state.baseline = (1.0 - self.dos_ema_alpha) * state.baseline + self.dos_ema_alpha * float(rate)

    def _check_dos_rate(self, key: str, rate: float) -> Optional[tuple[float, Optional[float], float]]:
        """Evaluate rate against the link's dynamic ceiling.

        Returns (limit, baseline, confidence) on breach; otherwise updates the
        normal baseline and returns None. Freezing the baseline on breach stops
        an ongoing flood from dragging the moving average upward.
        """
        state = self._rate_baselines.setdefault(key, _RateState())
        limit = self._active_rate_limit(state)
        if rate > limit:
            excess = (rate - limit) / max(limit, 1.0)
            confidence = round(0.7 + 0.29 * min(1.0, excess), 2)
            return limit, state.baseline, confidence

        self._update_rate_baseline(state, rate)
        return None

    def current_limits(self) -> dict[str, dict[str, float | int | bool | None]]:
        """Snapshot of each tracked link's ongoing baseline and active DoS ceiling."""
        return {
            key: {
                "baseline_rate": round(state.baseline, 2) if state.baseline is not None else None,
                "active_limit": round(self._active_rate_limit(state), 2),
                "samples": state.samples,
                "warmed_up": self.adaptive_dos and state.samples >= self.dos_warmup_samples,
            }
            for key, state in self._rate_baselines.items()
        }

    def evaluate_peer(self, peer: int, reporter: int, rate: float) -> Optional[Verdict]:
        """Judge a per-peer 1 s statistic reported by a node (TELEMETRY line)."""
        if peer not in self.known_nodes:
            return Verdict(str(peer), "ROGUE_NODE", 0.95,
                            f"Unregistered node {peer} heard by N{reporter}")
        breach = self._check_dos_rate(f"peer:{peer}->{reporter}", rate)
        if breach is not None:
            limit, baseline, confidence = breach
            base_note = f", baseline {baseline:.1f}" if baseline is not None else ""
            return Verdict(str(peer), "DOS", confidence,
                            f"N{reporter} receives {rate:.1f} pkts/s from N{peer} in a 1 s window "
                            f"(dynamic limit {limit:.1f} pkts/s{base_note})")
        return None

    def evaluate(self, telemetry: dict) -> Optional[Verdict]:
        source = telemetry["source"]
        is_known = int(source) in self.known_nodes

        rate = float(telemetry.get("packet_rate", 0) or 0)
        duplicates = int(telemetry.get("duplicate_count", 0) or 0)
        seq_anomalies = int(telemetry.get("sequence_anomalies", 0) or 0)

        link_rate_key = f"rx:{source}->{telemetry.get('destination', '*')}"
        rate_state = self._rate_baselines.setdefault(link_rate_key, _RateState())
        limit = self._active_rate_limit(rate_state)

        # RSSI describes the last radio hop; only direct frames (ttl == initial_ttl)
        # reflect the sender's own signal strength.
        ttl = telemetry.get("ttl")
        is_direct = ttl is None or ttl >= self.initial_ttl
        heard_by = str(telemetry.get("receiver") or telemetry["destination"])
        rssi_link_key = f"{source}->{heard_by}"
        rssi = telemetry.get("rssi_instant", telemetry.get("rssi")) if is_direct else None
        rssi_baseline = self._rssi_baseline.get(rssi_link_key)
        rssi_delta = abs(rssi - rssi_baseline) if (rssi is not None and rssi_baseline is not None) else 0.0

        if self.ml_engine is not None:
            features = {
                "packet_rate": rate,
                "rate_ratio": rate / max(limit, 1.0),
                "duplicate_count": float(duplicates),
                "sequence_anomalies": float(seq_anomalies),
                "rssi_delta": float(rssi_delta),
                "is_known_node": 1.0 if is_known else 0.0,
            }
            attack_type, confidence = self.ml_engine.predict(features)
            if attack_type != "NORMAL" and confidence >= self.ml_confidence_threshold:
                return Verdict(
                    source,
                    attack_type,
                    confidence,
                    f"ML ({self.ml_engine.model_name}) detected {attack_type} "
                    f"(rate={rate:.1f}/{limit:.1f} pkts/s, dup={duplicates}, dRSSI={rssi_delta:.1f} dBm)",
                )
            # Only update normal baselines when classified NORMAL (poisoning guard)
            if rate <= limit:
                self._update_rate_baseline(rate_state, rate)
            if rssi is not None and rssi_delta < self.rssi_jump_dbm:
                self._rssi_baseline[rssi_link_key] = rssi if rssi_baseline is None else 0.7 * rssi_baseline + 0.3 * rssi
            return None

        # Rule-based fallback path
        if not is_known:
            return Verdict(source, "ROGUE_NODE", 0.95,
                            f"Unregistered node {source} transmitting on the mesh")

        breach = self._check_dos_rate(link_rate_key, rate)
        if breach is not None:
            limit, baseline, confidence = breach
            base_note = f" (baseline {baseline:.1f})" if baseline is not None else ""
            return Verdict(source, "DOS", confidence,
                            f"Packet rate {rate:.1f} pkts/s exceeds dynamic "
                            f"{limit:.1f} pkts/s threshold{base_note}")

        if duplicates >= self.replay_dup_threshold:
            return Verdict(source, "REPLAY", 0.9,
                            f"{duplicates} repeated frames (same sequence number and TTL) "
                            f"in the current window")

        if not is_direct:
            return None

        if rssi is not None:
            if rssi_baseline is not None and rssi_delta >= self.rssi_jump_dbm:
                return Verdict(source, "SPOOFING", 0.7,
                                f"RSSI on link {source}->{heard_by} jumped "
                                f"{rssi_baseline:.0f} -> {rssi:.0f} dBm, inconsistent with the "
                                f"node's known radio identity")
            self._rssi_baseline[rssi_link_key] = rssi if rssi_baseline is None else 0.7 * rssi_baseline + 0.3 * rssi

        return None
