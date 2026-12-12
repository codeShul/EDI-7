# SecureMesh AI — Attack Simulation Suite Manual

> The collector labels rows from observed telemetry and explicit control
> metadata. Review labels before using captured data for ML evaluation.

This folder contains the complete attack orchestration and dataset generation toolkit for Member 2 of the SecureMesh AI project.

It generates labeled CSV datasets (DoS, Replay, Spoofing, Drop_Anomaly, Rogue Node, Blackhole) from the ESP32 mesh testbed for Member 3's ML intrusion detection pipeline.

The attacker firmware boots idle and accepts one selected attack command over its own USB serial connection. In the five-board setup, Node 1 is the gateway, Nodes 2–4 are legitimate mesh members, and Node 5 (ESP32-CAM) is the attacker. Connect the gateway and attacker to separate USB data ports on the dashboard PC. The dashboard can trigger and stop an attack; it does not run an automatic cycle.

---

## 1. File Overview

| File | Description |
|---|---|
| `dataset_generator.py` | Listens to gateway JSON output and writes labeled CSV rows. Its optional `--auto-cycle` labeling is for legacy capture workflows; the hardware attacker is dashboard-controlled. |
| `esp32_attacker/esp32_attacker.ino` | Firmware for the manually controlled attacker board. It boots idle and accepts bounded `START` and `STOP` commands over USB serial. |
| `attack_controller.py` | CLI orchestrator for serial-controlled capture workflows and simulator use. The current dashboard sends hardware commands directly over a second Web Serial connection. |
| `attack_characteristics.md` | Reference guide describing expected telemetry signatures for each attack class. |
| `scenarios/` | JSON files defining multi-phase attack schedules (`default_scenario.json`, `fast_test_scenario.json`). |
| `mock_attacker.py` | Standalone serial emulator for testing without physical hardware. |
| `test_pipeline.py` | End-to-end automated integration test. |

---

## 2. Requirements & Setup

### Prerequisites
- Python 3.9+ (Python 3.11–3.14 supported)
- `pyserial` (required only when connecting to real hardware)

### Installation
Open a terminal in this folder and install dependencies:
```bash
pip install pyserial
```

---

## 3. Quick Start: Testing Without Hardware (Simulation Mode)

You can exercise the dataset tooling without ESP32 boards. This simulator workflow is separate from the dashboard-controlled hardware attack flow.

### Step 1: Run the dataset generator
```bash
python dataset_generator.py --simulate --output dataset.csv
```
This captures simulated telemetry. `--auto-cycle` is a legacy labeling option and does not represent attacks actually triggered from the dashboard.

### Step 2: View the Generated Dataset
Open `dataset.csv` in Excel or VS Code and inspect the labels before using it for evaluation. Add `--format features` to capture the feature schema.

### Alternative: scripted scenarios via the controller

For simulated controller scenarios, use:
```bash
# Terminal 1
python dataset_generator.py --simulate --output dataset.csv
# Terminal 2
python attack_controller.py --mock --scenario scenarios/default_scenario.json
```

---

## 4. Running With Physical Hardware (ESP32 Boards)

### Step 1: Flash the Attacker Board
1. Open the Arduino IDE.
2. Open the `esp32_attacker` folder (`File > Open...` -> select `attack-simulation/esp32_attacker/esp32_attacker.ino`).
3. Select your ESP32 board (`Tools > Board > ESP32 Arduino > ESP32 Dev Module`).
4. Connect your designated attacker ESP32 via USB and select its COM port (e.g. `COM10`).
5. Click **Upload**. The five-board profile uses `ATTACKER_NODE_ID=5` (the firmware default). Use `ATTACKER_NODE_ID=3` only for the older three-board demo.

### Step 2: Flash the Gateway Board
Flash `firmware/mesh_node/mesh_node.ino` onto Node 1, configured as the gateway in `firmware/common/MeshConfig.h` (e.g. `COM9`). It prints JSON events over USB serial. Nodes 2–4 run the normal-node firmware with their configured identities.

> The gateway only logs frames it receives. Select Node 1 as the target when you want the attack's gateway alerts to appear in the dashboard feed.

Connect Node 1 and Node 5 to separate USB data ports on the same PC. Power Nodes 2–4 so they join the mesh. Close Arduino Serial Monitor/Plotter first. The dashboard controls the attacker; it remains idle until you select and start an attack.

### Step 3: Capture a clean baseline (attacker idle)
```bash
python dataset_generator.py --port COM9 --baud 115200 --output baseline.csv
```
Let it run for a few minutes, then stop it (Ctrl+C). Treat the resulting rows as a baseline only after confirming no attack was active.

### Step 4: Capture a selected attack
Use the dashboard's **Connect attacker USB** button to select Node 5's other COM port, then choose an attack, target, duration, and packet interval. Start and stop the attack from the dashboard. For standalone dataset capture, `dataset_generator.py` can read the gateway stream, but labels must be recorded against the actual dashboard-triggered attack window; `--auto-cycle` does not reflect this manual schedule.
```bash
python dataset_generator.py --port COM9 --baud 115200 --output attack.csv
```

Merge `baseline.csv` and `attack.csv` (same columns, just concatenate the rows) for training.

---

## 5. Telemetry Schema Reference

### `--format telemetry` (default)

| Column | Description |
|---|---|
| `timestamp` | Epoch seconds when the line was logged |
| `reporter` | Node that computed the statistic (the gateway, 3) |
| `target` | Peer being profiled |
| `rate` | Packets received from that peer in the last second |
| `avg_rssi` | Average signal strength from that peer (dBm) |
| `drops` | Cumulative missing sequence numbers (includes frames sent to other nodes, so it is not pure loss) |
| `label` | Dataset label. Verify it against the attack selected and its actual start/stop window before using it as ground truth. |

Known limits of this format: the firmware's `TELEMETRY` only covers node IDs 1-5, so a rogue node is invisible (rogue-phase rows are skipped rather than mislabeled), and replayed frames with old sequence numbers are ignored by it, so a replay only shows as a small rate bump. Use `--format features` if you need those.

### `--format features` (12 columns, built from `RX` lines)

The fixed 12-column schema used by the ML feature-engineering guide:

| Column | Type | Description |
|---|---|---|
| `timestamp` | Float | Unix epoch timestamp of window evaluation |
| `source_node_id` | String / Int | Originating node ID (e.g. `1`, `2`, `4`, `99`) |
| `destination_node_id` | String / Int | Target node ID |
| `packet_rate` | Float | Rolling packets/second over a 2.0-second window |
| `packet_loss` | Float | Calculated packet loss percentage (0.0 to 100.0) |
| `latency_ms` | Float | Packet transit latency in milliseconds |
| `rssi` | Int | Received signal strength in dBm (-90 to -30) |
| `retransmissions` | Int | Count of packet retransmission attempts |
| `sequence_number` | Int | Current packet sequence number |
| `duplicate_packets` | Int | Number of duplicate/backward sequence packets |
| `node_identity_status` | Int | `0` = Known / Valid node, `1` = Suspicious / Foreign node |
| `label` | String | Ground truth: `Normal`, `DoS`, `Replay`, `Spoofing`, `Rogue_Node` |

---

## 6. How Transition Filtering Works

When switching attack modes (e.g. Normal $\to$ DoS), the radio channel takes 1–2 seconds to transition.

To avoid recording ambiguous transitional packets that confuse the ML training pipeline:
- `dataset_generator.py` discards telemetry evaluated within `--transition-buffer` seconds (default: `1.5s`) of any mode switch.
- Only stable, steady-state packets are written to the CSV file.

---

## 7. Creating Custom Attack Scenarios

Create a JSON file in `scenarios/` with the following structure:

```json
{
  "name": "Custom Test",
  "attacker_id": 4,
  "phases": [
    {
      "mode": "NORMAL",
      "duration_s": 30,
      "description": "Baseline traffic"
    },
    {
      "mode": "DOS",
      "duration_s": 45,
      "parameters": {
        "packet_rate_ms": 10
      },
      "description": "Flooding test"
    },
    {
      "mode": "NORMAL",
      "duration_s": 20,
      "description": "Recovery"
    }
  ]
}
```

Run it with:
```bash
python attack_controller.py --scenario scenarios/my_custom_scenario.json
```

---

## 8. Automated Self-Test

To verify that the entire pipeline functions correctly:
```bash
python test_pipeline.py
```
This script launches mock firmware, runs a fast multi-phase scenario, and verifies that the output CSV contains valid data across all 5 classes with exact schema compliance.

---

## 9. Troubleshooting

- **`PermissionError: [Errno 13] Permission denied: 'COM...'`**: Ensure no other program (such as the Arduino Serial Monitor or another script) has the COM port open.
- **`ModuleNotFoundError: No module named 'serial'`**: Run `pip install pyserial` (make sure it is `pyserial`, not `serial`).
- **Generator shows 0 rows recorded**: Verify that the gateway ESP32 is outputting valid JSON lines, or use `--simulate` if testing without hardware.
