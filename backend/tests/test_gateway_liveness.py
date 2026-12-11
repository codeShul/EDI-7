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
    def test_usb_state_and_observed_peers(self):
        source = SerialSource("TEST", 115200)

        async def idle_packets():
            await asyncio.Event().wait()
            yield {}

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(config, "DB_PATH", str(Path(tmp) / "test.db")),
            patch.object(config, "API_TOKEN", "test"),
            patch("backend.server.get_source", return_value=source),
            patch.object(source, "packets", idle_packets),
            TestClient(app) as client,
        ):
            client.headers["Authorization"] = "Bearer test"

            def status():
                return client.get("/api/status").json()

            def nodes():
                return {n["node_id"]: n["status"] for n in client.get("/api/nodes").json()}

            def post(**record):
                self.assertEqual(client.post("/api/telemetry", json=record).status_code, 200)

            self.assertTrue(all(n["last_seen"] is None for n in client.get("/api/nodes").json()))
            self.assertFalse(status()["serial_connected"])
            self.assertEqual(status()["network_status"], "WAITING_FOR_GATEWAY")
            source.connected = True
            self.assertEqual(status()["network_status"], "WAITING_FOR_GATEWAY")
            post(type="TX", src=1, dst=3, hop=2, delivery="FAIL")
            self.assertEqual(status()["active_nodes"], 1)
            self.assertEqual(nodes()["2"], "OFFLINE")
            post(type="RX", src=2, dst=1, receiver=1, action="SPOOF_FLAGGED")
            self.assertEqual(nodes()["2"], "OFFLINE")
            post(type="TX", src=1, dst=3, hop=2, delivery="SUCCESS")
            self.assertEqual(nodes()["2"], "HEALTHY")
            self.assertEqual(nodes()["3"], "OFFLINE")
            post(type="TELEMETRY", src=3, receiver=1, rate=0)
            self.assertEqual(nodes()["3"], "OFFLINE")
            post(type="TELEMETRY", src=3, receiver=1, rate=1)
            self.assertEqual(status()["active_nodes"], 3)
            self.assertEqual(status()["network_status"], "HEALTHY")
            source.connected = False
            self.assertEqual(status()["network_status"], "WAITING_FOR_GATEWAY")
