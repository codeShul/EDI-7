"""Integration and unit tests for the ML IDS pipeline and TinyML C++ export."""
from __future__ import annotations

import tempfile
import shutil
import subprocess
import unittest
from unittest.mock import patch
from pathlib import Path

from fastapi.testclient import TestClient
import backend.config as cfg
from backend.decision_engine.decision_rules import DecisionEngine
from ml.inference.ids_engine import MLIDSEngine
from ml.inference.forest_export_c import export_forest
from sklearn.ensemble import RandomForestClassifier
from ml.training.generate_dataset import FEATURE_NAMES
import joblib
import pandas as pd
import numpy as np
from ml.inference.model_export_c import export_to_cpp, _emit_tree_node
from ml.training.generate_dataset import CLASSES, generate_dataset
from ml.training.train_models import train_and_evaluate


class TestMLPipeline(unittest.TestCase):
    def test_telemetry_tracks_direct_rssi_separately_from_relays(self):
        compiler = shutil.which("g++")
        if compiler is None:
            self.skipTest("C++ compiler unavailable")
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "Arduino.h").write_text(
                "#include <cstdint>\n#include <cstring>\n"
                "struct SerialStub { template<class... T> void printf(const char*, T...) {} };\n"
                "extern SerialStub Serial;\n", encoding="utf-8"
            )
            source = directory / "telemetry.cpp"
            source.write_text("""
#include "firmware/common/TelemetryEngine.h"
SerialStub Serial;
int main() {
    init_telemetry();
    update_telemetry(2, 1, -45, true);
    update_telemetry(2, 2, -85, false);
    if (telemetry_table[2].packets_received != 2) return 1;
    if (telemetry_table[2].rssi_sum != -130) return 2;
    if (telemetry_table[2].direct_packets != 1) return 3;
    if (telemetry_table[2].direct_rssi_sum != -45) return 4;
    return 0;
}
""", encoding="utf-8")
            executable = directory / "telemetry.exe"
            subprocess.run([compiler, "-I", str(directory), "-I", str(root),
                            str(source), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)

    def test_firmware_forest_classifies_unregistered_windows(self):
        compiler = shutil.which("g++")
        if compiler is None:
            self.skipTest("C++ compiler unavailable")
        root = Path(__file__).resolve().parents[2]
        source = """
#include "firmware/common/FirmwareIDS.h"
int main() {
    float confidence = 0;
    if (firmware_predict_with_conf(3, 0.1f, 0, 0, 0, 0, &confidence) != TINYML_ROGUE_NODE) return 1;
    if (firmware_predict_with_conf(50, 50.0f/30, 0, 0, 0, 0, &confidence) != TINYML_DOS) return 2;
    if (firmware_predict_with_conf(10, 10.0f/30, 5, 0, 0, 0, &confidence) != TINYML_REPLAY) return 3;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            test_source = Path(tmp) / "model.cpp"
            executable = Path(tmp) / "model.exe"
            test_source.write_text(source, encoding="utf-8")
            subprocess.run([compiler, "-I", str(root), str(test_source), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)

    def test_forest_cpp_matches_python_probabilities(self):
        compiler = shutil.which("g++")
        if compiler is None:
            self.skipTest("C++ compiler unavailable")
        from ml.inference.model_export_c import CLASS_TO_ENUM

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = pd.read_csv(generate_dataset(root / "data.csv", samples_per_class=50, seed=3))
            model = RandomForestClassifier(n_estimators=5, max_depth=5, random_state=42)
            model.fit(data[FEATURE_NAMES], data["label"])
            model_path = root / "forest.joblib"
            joblib.dump({"model": model, "feature_names": FEATURE_NAMES}, model_path)
            export_forest(model_path, root / "ForestModel.h")
            source = root / "check.cpp"
            source.write_text(r"""
#include <iostream>
#include <iomanip>
#include "ForestModel.h"
int main() {
    float features[6];
    while (std::cin >> features[0] >> features[1] >> features[2] >> features[3] >> features[4] >> features[5]) {
        float confidence;
        int label = forest_predict(features, &confidence);
        std::cout << label << " " << std::setprecision(9) << confidence << "\n";
    }
}
""", encoding="utf-8")
            executable = root / "check.exe"
            subprocess.run([compiler, str(source), "-o", str(executable)], check=True)
            features = data[FEATURE_NAMES].sample(n=200, random_state=9).astype(np.float32)
            input_text = features.to_csv(index=False, header=False, sep=" ")
            result = subprocess.run([str(executable)], input=input_text, text=True,
                                    capture_output=True, check=True)
            cpp_rows = [line.split() for line in result.stdout.splitlines()]
            expected_probs = model.predict_proba(features)
            self.assertEqual(len(cpp_rows), len(features))
            for row, probs in zip(cpp_rows, expected_probs):
                best = int(np.argmax(probs))
                self.assertEqual(int(row[0]), CLASS_TO_ENUM[str(model.classes_[best])][1])
                self.assertAlmostEqual(float(row[1]), float(probs[best]), places=6)

    def test_export_rejects_unknown_class(self):
        from types import SimpleNamespace
        tree = SimpleNamespace(feature=[-2], value=[[[1]]])
        with self.assertRaisesRegex(ValueError, "unsupported class"):
            _emit_tree_node(tree, [], ["Unrecognized"], 0, 1)

    @classmethod
    def setUpClass(cls):
        cls._model_tmp = tempfile.TemporaryDirectory()
        root = Path(cls._model_tmp.name)
        dataset = root / "dataset.csv"
        cls._models_dir = root / "models"
        generate_dataset(dataset, samples_per_class=100, seed=7)
        train_and_evaluate(dataset, cls._models_dir, seed=7)

    @classmethod
    def tearDownClass(cls):
        cls._model_tmp.cleanup()

    def test_history_survives_restart_and_isolation_is_session_scoped(self) -> None:
        from backend.server import app

        with tempfile.TemporaryDirectory() as tmp, patch.object(cfg, "DB_PATH", str(Path(tmp) / "test.db")), patch.object(cfg, "SIMULATE", True):
            with TestClient(app) as client:
                self.assertEqual(client.get("/api/status").status_code, 200)
                self.assertIn(client.post("/api/login", json={"token": "ignored"}).status_code, (404, 405))
                with client.websocket_connect("/ws", headers={"Origin": "http://testserver"}):
                    pass
                response = client.post("/api/telemetry", json={
                    "type": "ALERT", "src": 1, "receiver": 3,
                    "action": "DETECTED", "threat": "SPOOFING",
                })
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(1, client.get("/api/topology").json()["isolated"])
                self.assertTrue(any(e["event_type"] == "ATTACK_DETECTED" and e["action"] == "DETECTED" for e in client.get("/api/events").json()))
                client.post("/api/telemetry", json={"type": "ALERT", "src": 2, "receiver": 3,
                            "action": "LOG_ONLY", "threat": "DOS"})
                self.assertNotIn(2, client.get("/api/topology").json()["isolated"])
                self.assertTrue(any(e["action"] == "LOG_ONLY" for e in client.get("/api/events").json()))
                # Today profile has legitimate nodes 1-2; isolate Node 2 for
                # session isolation rather than addressing the other profile's attacker.
                self.assertEqual(client.post("/api/control/isolate", json={"node_id": 2}).status_code, 200)
            with TestClient(app) as client:
                self.assertNotIn(2, client.get("/api/topology").json()["isolated"])
                self.assertTrue(any(e["event_type"] == "ATTACK_DETECTED" and e["action"] == "DETECTED" for e in client.get("/api/events").json()))

    def test_ml_engine_loads_trained_model_and_classifies_all_classes(self) -> None:
        engine = MLIDSEngine.try_load(self._models_dir / "ids_model.joblib")
        self.assertIsNotNone(engine)

        cases = [
            ({"packet_rate": 2.5, "rate_ratio": 0.25, "duplicate_count": 0, "sequence_anomalies": 0, "rssi_delta": 2.0, "is_known_node": 1}, "NORMAL"),
            ({"packet_rate": 45.0, "rate_ratio": 3.0, "duplicate_count": 0, "sequence_anomalies": 1, "rssi_delta": 1.5, "is_known_node": 1}, "DOS"),
            ({"packet_rate": 6.0, "rate_ratio": 0.6, "duplicate_count": 5, "sequence_anomalies": 0, "rssi_delta": 2.0, "is_known_node": 1}, "REPLAY"),
            ({"packet_rate": 4.0, "rate_ratio": 0.4, "duplicate_count": 0, "sequence_anomalies": 1, "rssi_delta": 24.0, "is_known_node": 1}, "SPOOFING"),
            ({"packet_rate": 3.0, "rate_ratio": 0.1, "duplicate_count": 0, "sequence_anomalies": 0, "rssi_delta": 0.0, "is_known_node": 0}, "ROGUE_NODE"),
        ]
        for features, expected in cases:
            label, conf = engine.predict(features)
            self.assertEqual(label, expected)
            self.assertGreaterEqual(conf, 0.70)

    def test_decision_engine_with_ml_detects_attacks_and_preserves_relay_guard(self) -> None:
        ml_engine = MLIDSEngine.try_load(self._models_dir / "ids_model.joblib")
        self.assertIsNotNone(ml_engine)

        de = DecisionEngine(
            dos_threshold=30.0,
            rssi_jump_dbm=15.0,
            known_nodes={1, 2, 3, 4, 5},
            ml_engine=ml_engine,
        )

        # Warm up normal link 1->3
        for _ in range(5):
            pkt = {
                "source": "1",
                "destination": "3",
                "receiver": 3,
                "packet_rate": 2.0,
                "duplicate_count": 0,
                "sequence_anomalies": 0,
                "ttl": 4,
                "rssi_instant": -52.0,
            }
            self.assertIsNone(de.evaluate(pkt))

        # Relayed packet (ttl=3 < initial_ttl=4) with different RSSI must NOT falsely trigger Spoofing
        relayed = {
            "source": "1",
            "destination": "3",
            "receiver": 3,
            "packet_rate": 2.0,
            "duplicate_count": 0,
            "sequence_anomalies": 0,
            "ttl": 3,
            "rssi_instant": -78.0,
        }
        self.assertIsNone(de.evaluate(relayed))

        # Direct spoofed packet (ttl=4, large RSSI jump) triggers SPOOFING
        spoofed = dict(relayed, ttl=4)
        verdict = de.evaluate(spoofed)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "SPOOFING")

        # Moderate DoS flood (18 pkts/s > dynamic limit 10.0) triggers DOS
        dos = {
            "source": "1",
            "destination": "3",
            "receiver": 3,
            "packet_rate": 18.0,
            "duplicate_count": 0,
            "sequence_anomalies": 0,
            "ttl": 4,
            "rssi_instant": -52.0,
        }
        verdict = de.evaluate(dos)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "DOS")

        # Replay attack
        replay = dict(dos, packet_rate=4.0, duplicate_count=4)
        verdict = de.evaluate(replay)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "REPLAY")

        # Rogue node
        rogue = dict(dos, source="99", packet_rate=2.0)
        verdict = de.evaluate(rogue)
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict.attack_type, "ROGUE_NODE")

    def test_end_to_end_training_and_cpp_export_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            csv_path = tmp_dir / "dataset.csv"
            models_dir = tmp_dir / "models"
            header_path = tmp_dir / "TinyMLModel.h"

            generate_dataset(csv_path, samples_per_class=100, seed=7)
            report = train_and_evaluate(csv_path, models_dir, seed=7)
            self.assertEqual(set(report["classes"]), set(CLASSES))
            self.assertGreaterEqual(report["models"][report["selected_backend_model"]]["test_accuracy"], 0.95)

            export_to_cpp(models_dir / "tinyml_tree.joblib", header_path)
            content = header_path.read_text(encoding="utf-8")
            self.assertIn("tinyml_predict_with_conf", content)
            self.assertIn("TINYML_DOS", content)
            self.assertIn("TINYML_SPOOFING", content)

    def test_fastapi_displays_firmware_alert_without_pc_inference(self) -> None:
        cfg.SIMULATE = True
        from backend.server import app

        with tempfile.TemporaryDirectory() as tmp, patch.object(cfg, "DB_PATH", str(Path(tmp) / "test.db")), TestClient(app) as client:
            status = client.get("/api/status").json()
            self.assertEqual(status["detection_authority"], "firmware")

            # Simulate an on-device TinyML ALERT arriving from Node 3
            r = client.post("/api/telemetry", json={
                "type": "ALERT", "src": 4, "dst": 3, "receiver": 3,
                "action": "DETECTED", "threat": "DOS",
            })
            self.assertEqual(r.status_code, 200)
            events = client.get("/api/events?limit=10").json()
            self.assertTrue(any(e["attack_type"] == "DOS" and e["action"] == "DETECTED" for e in events))
            r = client.post("/api/telemetry", json={
                "type": "ALERT", "src": 2, "receiver": 1,
                "action": "DETECTED", "threat": "SPOOFING", "pkt_type": "MAC_CHECK",
            })
            self.assertEqual(r.status_code, 200)
            events = client.get("/api/events?limit=10").json()
            self.assertTrue(any("(MAC_CHECK)" in (e["detail"] or "") for e in events))
            topo = client.get("/api/topology").json()
            self.assertNotIn(4, topo["isolated"])


if __name__ == "__main__":
    unittest.main()
