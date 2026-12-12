import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import config
from backend.server import app
from backend.telemetry.serial_reader import SerialSource


class GatewayLivenessTests(unittest.TestCase):
    def _exercise_profile(self, legitimate, attacker, expected_links):
        source = SerialSource("TEST", 115200)

        async def idle_packets():
            await asyncio.Event().wait()
            yield {}

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(config, "DB_PATH", str(Path(tmp) / "test.db")),
            patch.object(config, "NODE_IDS", [*legitimate, attacker]),
            patch.object(config, "LEGITIMATE_NODE_IDS", legitimate),
            patch("backend.server.get_source", return_value=source),
            patch.object(source, "packets", idle_packets),
            TestClient(app) as client,
        ):
            def status():
                return client.get("/api/status").json()

            def nodes():
                return {n["node_id"]: n["status"] for n in client.get("/api/nodes").json()}

            def post(**record):
                self.assertEqual(client.post("/api/telemetry", json=record).status_code, 200)

            self.assertTrue(all(n["last_seen"] is None for n in client.get("/api/nodes").json()))
            self.assertFalse(status()["serial_connected"])
            self.assertEqual(status()["network_status"], "WAITING_FOR_GATEWAY")
            self.assertEqual(status()["total_nodes"], len(legitimate) + 1)
            self.assertEqual(status()["total_links"], expected_links)
            topology = client.get("/api/topology").json()
            self.assertEqual(topology["mesh_nodes"], legitimate)
            mesh_links = [link for link in topology["links"]
                          if link["source"] in legitimate and link["destination"] in legitimate]
            self.assertEqual(len(mesh_links), expected_links)
            self.assertTrue(all(link["status"] == "ACTIVE" for link in mesh_links))
            source.connected = True
            self.assertEqual(status()["network_status"], "WAITING_FOR_GATEWAY")
            post(type="TX", src=1, dst=legitimate[-1], hop=legitimate[-1], delivery="FAIL")
            self.assertEqual(status()["active_nodes"], 1)
            self.assertEqual(nodes()["2"], "OFFLINE")
            post(type="RX", src=2, dst=1, receiver=1, action="SPOOF_FLAGGED")
            self.assertEqual(nodes()["2"], "OFFLINE")
            post(type="TX", src=1, dst=legitimate[-1], hop=legitimate[-1], delivery="SUCCESS")
            self.assertEqual(nodes()[str(legitimate[-1])], "HEALTHY")
            self.assertEqual(nodes()[str(attacker)], "OFFLINE")
            self.assertEqual(status()["active_nodes"], 2)
            # The gateway displays firmware-authored detection reports; the PC
            # must not classify or isolate the reported attacker itself.
            post(type="ALERT", src=attacker, receiver=1, action="DETECTED", threat="ROGUE_NODE")
            self.assertEqual(nodes()[str(attacker)], "OFFLINE")
            self.assertEqual(status()["active_nodes"], 2)
            self.assertEqual(status()["network_status"], "HEALTHY")
            self.assertTrue(any(e["attack_type"] == "ROGUE_NODE" and e["action"] == "DETECTED"
                                for e in client.get("/api/events").json()))
            source.connected = False
            self.assertEqual(status()["network_status"], "WAITING_FOR_GATEWAY")

    def test_today_profile(self):
        self._exercise_profile([1, 2], 3, 1)

    def test_original_profile(self):
        self._exercise_profile([1, 2, 3, 4], 5, 6)
