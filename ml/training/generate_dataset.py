"""Generate labeled telemetry datasets for training SecureMesh AI IDS models.

Produces 6 hardware-aligned features computable identically on the FastAPI
backend (from PacketAggregator + DecisionEngine baselines) and on ESP32 nodes:
  packet_rate, rate_ratio, duplicate_count, sequence_anomalies, rssi_delta, is_known_node
"""
from __future__ import annotations

import argparse
import csv
import random
from pathlib import Path

FEATURE_NAMES = [
    "packet_rate",
    "rate_ratio",
    "duplicate_count",
    "sequence_anomalies",
    "rssi_delta",
    "is_known_node",
]

CLASSES = ["Normal", "DoS", "Replay", "Spoofing", "Rogue_Node"]

DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "data" / "labeled_dataset.csv"


def _sample_normal(rng: random.Random) -> list:
    # Include both typical low-rate ESP-NOW nodes (0.5-6 pkts/s) and busy sensors (8-22 pkts/s)
    if rng.random() < 0.8:
        rate = round(rng.uniform(0.5, 6.0), 2)
        active_limit = max(10.0, rate * rng.uniform(2.2, 3.8))
    else:
        rate = round(rng.uniform(8.0, 22.0), 2)
        active_limit = max(10.0, rate * rng.uniform(2.0, 3.2))
    rate_ratio = round(rate / active_limit, 3)
    # Occasional retry burst or transient RF fade on real ESP-NOW
    dup_count = rng.choices([0, 1, 2], weights=[0.90, 0.08, 0.02])[0]
    seq_anomalies = rng.randint(0, 3) if rng.random() < 0.25 else 0
    rssi_delta = round(abs(rng.gauss(0.0, 3.8)), 2)
    rssi_delta = min(rssi_delta, 14.5)
    return [rate, rate_ratio, dup_count, seq_anomalies, rssi_delta, 1, "Normal"]


def _sample_dos(rng: random.Random) -> list:
    # Cover both moderate floods against quiet links (12-28 pkts/s) and heavy floods (35-120 pkts/s)
    if rng.random() < 0.35:
        baseline = rng.uniform(1.0, 3.0)
        active_limit = max(10.0, baseline * 3.0)
        rate = round(rng.uniform(12.5, 28.0), 2)
    else:
        baseline = rng.uniform(1.0, 12.0)
        active_limit = max(10.0, baseline * 3.0)
        rate = round(rng.uniform(max(32.0, active_limit * 1.1), 120.0), 2)
    rate_ratio = round(rate / active_limit, 3)
    dup_count = rng.randint(0, 2)
    seq_anomalies = rng.randint(0, 4)
    rssi_delta = round(abs(rng.gauss(0.0, 3.5)), 2)
    known = rng.choice([0, 1])
    if not known:
        rate_ratio, seq_anomalies, rssi_delta = round(rate / 30.0, 3), 0, 0.0
    return [rate, rate_ratio, dup_count, seq_anomalies, rssi_delta, known, "DoS"]


def _sample_replay(rng: random.Random) -> list:
    rate = round(rng.uniform(2.0, 18.0), 2)
    active_limit = max(10.0, rng.uniform(10.0, 30.0))
    rate_ratio = round(min(0.95, rate / active_limit), 3)
    dup_count = rng.randint(3, 18)
    seq_anomalies = rng.randint(0, 2)
    rssi_delta = round(abs(rng.gauss(0.0, 3.5)), 2)
    known = rng.choice([0, 1])
    if not known:
        rate_ratio, seq_anomalies, rssi_delta = round(rate / 30.0, 3), 0, 0.0
    return [rate, rate_ratio, dup_count, seq_anomalies, rssi_delta, known, "Replay"]


def _sample_spoofing(rng: random.Random) -> list:
    rate = round(rng.uniform(1.5, 14.0), 2)
    active_limit = max(10.0, rng.uniform(10.0, 30.0))
    rate_ratio = round(min(0.95, rate / active_limit), 3)
    dup_count = 1 if rng.random() < 0.1 else 0
    seq_anomalies = rng.randint(0, 5)
    rssi_delta = round(rng.uniform(15.0, 40.0), 2)
    return [rate, rate_ratio, dup_count, seq_anomalies, rssi_delta, 1, "Spoofing"]


def _sample_rogue(rng: random.Random) -> list:
    rate = round(rng.uniform(0.5, 25.0), 2)
    active_limit = max(10.0, rng.uniform(10.0, 30.0))
    rate_ratio = round(rate / active_limit, 3)
    dup_count = rng.randint(0, 2)
    seq_anomalies = rng.randint(0, 4)
    rssi_delta = round(rng.uniform(0.0, 25.0), 2)
    return [rate, round(rate / 30.0, 3), dup_count, 0, 0.0, 0, "Rogue_Node"]


GENERATORS = {
    "Normal": _sample_normal,
    "DoS": _sample_dos,
    "Replay": _sample_replay,
    "Spoofing": _sample_spoofing,
    "Rogue_Node": _sample_rogue,
}


def generate_dataset(output_path: Path = DEFAULT_OUTPUT, samples_per_class: int = 1200, seed: int = 42) -> Path:
    rng = random.Random(seed)
    rows = []
    for label, fn in GENERATORS.items():
        for _ in range(samples_per_class):
            rows.append(fn(rng))
    rng.shuffle(rows)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(FEATURE_NAMES + ["label"])
        writer.writerows(rows)
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate labeled dataset for SecureMesh AI IDS.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--samples-per-class", type=int, default=1200)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    out = generate_dataset(args.output, args.samples_per_class, args.seed)
    print(f"Wrote {args.samples_per_class * len(CLASSES)} rows to {out}")


if __name__ == "__main__":
    main()
