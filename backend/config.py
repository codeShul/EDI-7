"""Central runtime configuration for the SecureMesh AI gateway backend.

Every value can be overridden via environment variable so the same code runs
against a real ESP32 gateway (SECUREMESH_SIMULATE=0) or the built-in traffic
simulator (the default, useful before hardware/firmware is ready).
"""
import os
from pathlib import Path

API_TOKEN = os.getenv("SECUREMESH_API_TOKEN", "")

# Profile "today": nodes 1-2 are legitimate and node 3 attacks.
# Profile "original": nodes 1-4 are legitimate and node 5 attacks.
ROLE_PROFILE = os.getenv("SECUREMESH_ROLE_PROFILE", "today").lower()
if ROLE_PROFILE == "today":
    GATEWAY_ID = 1
    LEGITIMATE_NODE_IDS = [1, 2]
    ATTACKER_ID = 3
elif ROLE_PROFILE == "original":
    GATEWAY_ID = 1
    LEGITIMATE_NODE_IDS = [1, 2, 3, 4]
    ATTACKER_ID = 5
else:
    raise ValueError("SECUREMESH_ROLE_PROFILE must be 'today' or 'original'")
NODE_IDS = [*LEGITIMATE_NODE_IDS, ATTACKER_ID]
NODE_COUNT = len(NODE_IDS)

SIMULATE = os.getenv("SECUREMESH_SIMULATE", "1") != "0"
SIMULATOR_START_PAUSED = os.getenv("SECUREMESH_SIMULATOR_START_PAUSED", "0") == "1"
SERIAL_PORT = os.getenv("SECUREMESH_SERIAL_PORT", "COM9")
SERIAL_BAUDRATE = int(os.getenv("SECUREMESH_BAUDRATE", "115200"))

DB_PATH = os.getenv("SECUREMESH_DB_PATH", str(Path(__file__).parent / "securemesh.db"))

TELEMETRY_WINDOW_SECONDS = float(os.getenv("SECUREMESH_WINDOW_SECONDS", "2.0"))
DOS_PACKET_RATE_THRESHOLD = float(os.getenv("SECUREMESH_DOS_THRESHOLD", "30.0"))
DOS_RATE_ADAPTIVE = os.getenv("SECUREMESH_DOS_ADAPTIVE", "1") != "0"
DOS_RATE_MULTIPLIER = float(os.getenv("SECUREMESH_DOS_MULTIPLIER", "3.0"))
DOS_RATE_MIN_FLOOR = float(os.getenv("SECUREMESH_DOS_MIN_FLOOR", "10.0"))
DOS_RATE_EMA_ALPHA = float(os.getenv("SECUREMESH_DOS_EMA_ALPHA", "0.15"))
DOS_RATE_WARMUP_SAMPLES = int(os.getenv("SECUREMESH_DOS_WARMUP", "5"))
RSSI_SPOOF_JUMP_DBM = float(os.getenv("SECUREMESH_RSSI_JUMP_DBM", "15.0"))
REPLAY_DUPLICATE_THRESHOLD = int(os.getenv("SECUREMESH_REPLAY_DUPLICATES", "3"))
INITIAL_TTL = int(os.getenv("SECUREMESH_INITIAL_TTL", "4"))  # firmware sets pkt.ttl = 4 on origination

ML_IDS_ENABLED = os.getenv("SECUREMESH_ML_IDS", "1") != "0"
ML_MODEL_PATH = os.getenv(
    "SECUREMESH_ML_MODEL",
    str(Path(__file__).resolve().parent.parent / "ml" / "models" / "ids_model.joblib"),
)
ML_CONFIDENCE_THRESHOLD = float(os.getenv("SECUREMESH_ML_CONFIDENCE", "0.70"))
