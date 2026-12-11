# How to Start the SecureMesh AI Application

This guide explains how to launch the complete end-to-end system: starting the backend server, connecting the hardware, and viewing the live dashboard.

## 1. Prerequisites (First Time Only)

Open a terminal in the root of your project folder and install the required Python packages for the backend server:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
```

## 2. Choose a Hardware Profile

Node 1 is the gateway in both profiles. Set the same profile name in the backend and dataset tools.

### Today (three boards available)

- Legitimate nodes: 1 and 2.
- Gateway: Node 1, USB connected to the PC.
- Attacker: Node 3.
- `SECUREMESH_PROFILE_ORIGINAL` remains `0` in `MeshConfig.h`; Nodes 1 and 2 will only route to each other.
- In Arduino IDE build options, compile the attacker sketch with `ATTACKER_NODE_ID=3`.

### Original project (five boards)

- Legitimate nodes: 1, 2, 3, and 4.
- Gateway: Node 1, USB connected to the PC.
- Attacker: Node 5 (ESP32-CAM); add its station MAC to `MeshConfig.h` before flashing.
- Set `SECUREMESH_PROFILE_ORIGINAL` to `1` and register Node 3's station MAC in `MeshConfig.h` before flashing the normal-node firmware.
- Compile the attacker sketch with `ATTACKER_NODE_ID=5`.

## 3. Hardware Setup

1. **Gateway Node (Node 1):** Connect Node 1 to the dashboard PC with a USB data cable. The dashboard opens its serial port through Web Serial.
2. **Attacker Node (today: Node 3):** Connect it to a second USB data port on the same PC. The dashboard opens this port separately to send attack commands.
3. **Close Serial Monitor:** Close Arduino Serial Monitor and Plotter before connecting either board from the dashboard.
4. Power Node 2 and any other participating boards. The dashboard and the attacker firmware use separate serial connections; the backend does not open either COM port directly.

Flash the same `firmware/mesh_node/mesh_node.ino` to each normal board over USB using **ESP32 Dev Module** (`esp32:esp32:esp32`). The board uses its registered Wi-Fi station MAC in `firmware/common/MeshConfig.h` to select its node ID. Flash `attack-simulation/esp32_attacker/esp32_attacker.ino` to Node 3 with `ATTACKER_NODE_ID=3`. Node 3 boots idle and attacks only when commanded from the dashboard.

## 4. Starting the Backend Server

The ESP32 network and on-device IDS continue operating without the PC or backend. The backend receives firmware telemetry and detection reports, stores them, and serves the dashboard; it does not run the IDS model. With the PC off, only monitoring and dashboard-controlled attacker commands are unavailable.

1. Open a terminal in your project root.
2. Run the server using Uvicorn:

```powershell
$env:SECUREMESH_SIMULATE="1"
$env:SECUREMESH_SIMULATOR_START_PAUSED="1" # prevents synthetic packets during hardware runs
$env:SECUREMESH_ROLE_PROFILE="today" # change to original for the full project topology
.\.venv\Scripts\python.exe -m uvicorn backend.server:app --host 127.0.0.1 --port 8000
```

3. Look for Uvicorn running on `http://127.0.0.1:8000`. The backend does not load an IDS model; it receives and displays the ESP32's telemetry and alerts.

## 4. Opening the Live Dashboard

The dashboard website (located in the `dashboard/` directory) is automatically hosted by the backend server.

1. Open a modern web browser (Google Chrome or Microsoft Edge).
2. Navigate to: [http://localhost:8000](http://localhost:8000)
3. The dashboard opens directly. Click **Connect USB (WebSerial)** and select Node 1's COM9 port.
4. Click **Connect attacker USB** and select Node 3's different COM port.
5. Choose the attack, target, duration, and packet interval, then click **Start selected attack**. **Stop attack** ends it early.

## What to Expect
- **Live Traffic:** You will immediately see nodes on the screen with animated lines representing the packets flying between them.
- **Telemetry:** The packet rate, RSSI, and drop counters will update in real-time.
- **Attack Detection:** ESP32 firmware makes runtime detection decisions and sends reports to the dashboard. Radio-level quarantine still requires firmware enforcement on each node.
- **Manual attacker control:** Node 3 stays idle until the dashboard sends a selected attack command over its USB serial port.

---

### Troubleshooting
- **Address already in use:** If the terminal says port 8000 is in use, you likely have another terminal window already running the server. Close it and try again.
- **Permission Denied (COM Port):** Close Arduino Serial Monitor/Plotter and make sure the gateway and attacker ports are different.
- **No data on the dashboard:** Make sure the Gateway (Node 1) appears in Windows Device Manager under Ports. The backend retries the configured port after a disconnect.
