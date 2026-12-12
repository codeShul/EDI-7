"""Central runtime configuration for the SecureMesh AI gateway backend.

Every value can be overridden via environment variable so the same code runs
against a real ESP32 gateway (SECUREMESH_SIMULATE=0) or the built-in traffic
simulator (the default, useful before hardware/firmware is ready).
"""
import os
from pathlib import Path

ROLE_PROFILE = os.getenv("SECUREMESH_ROLE_PROFILE", "current").lower()
if ROLE_PROFILE != "current":
    raise ValueError("SECUREMESH_ROLE_PROFILE must be 'current'")
GATEWAY_ID = 1
LEGITIMATE_NODE_IDS = [1, 2, 3, 4]
NODE_IDS = list(LEGITIMATE_NODE_IDS)
NODE_COUNT = len(NODE_IDS)

SIMULATE = os.getenv("SECUREMESH_SIMULATE", "1") != "0"
SIMULATOR_START_PAUSED = os.getenv("SECUREMESH_SIMULATOR_START_PAUSED", "0") == "1"
SERIAL_PORT = os.getenv("SECUREMESH_SERIAL_PORT", "COM9")
SERIAL_BAUDRATE = int(os.getenv("SECUREMESH_BAUDRATE", "115200"))

DB_PATH = os.getenv("SECUREMESH_DB_PATH", str(Path(__file__).parent / "securemesh.db"))

INITIAL_TTL = 4  # Matches firmware/common/MeshConfig.h for simulated frames.

TELEMETRY_WINDOW_SECONDS = float(os.getenv("SECUREMESH_WINDOW_SECONDS", "2.0"))
