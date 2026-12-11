# How to Start the SecureMesh AI Application

This guide explains how to launch the complete end-to-end system: starting the backend server, connecting the hardware, and viewing the live dashboard.

## 1. Prerequisites (First Time Only)

Open a terminal in the root of your project folder and install the required Python packages for the backend server:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
```

## 2. Hardware Setup

1. **Gateway Node (Node 1):** Plug Node 1 into your PC via USB. This is the node that bridges the mesh network to your computer.
2. **Close Serial Monitor:** Make sure the Arduino IDE Serial Monitor is **CLOSED**. If it is open, Python cannot read the COM port.
3. **Power other nodes:** Plug in your normal mesh nodes (Nodes 2 and 3) and your Attacker node (Node 4) to power banks or wall chargers so they start communicating.

Flash the same `firmware/mesh_node/mesh_node.ino` to each normal board over USB using **ESP32 Dev Module** (`esp32:esp32:esp32`). The board uses its registered Wi-Fi station MAC in `firmware/common/MeshConfig.h` to select its node ID. A power cable is sufficient for Node 2 after upload. Its firmware sends a heartbeat directly to Node 1 every three seconds.

## 3. Starting the Backend Server

The Python backend connects to the Gateway ESP32, processes the telemetry, runs the AI decision engine, and streams the data to the web dashboard.

1. Open a terminal in your project root.
2. Run the server using Uvicorn:

```powershell
$env:SECUREMESH_SIMULATE="0"
$env:SECUREMESH_SERIAL_PORT="COM5"  # Use the gateway port listed in Device Manager
.\.venv\Scripts\python.exe -m uvicorn backend.server:app --host 127.0.0.1 --port 8000
```

3. Look at the terminal output. You should see a message saying the server has successfully connected to the COM port and that Uvicorn is running on `http://127.0.0.1:8000`.
   The server also prints a generated access token; enter it in the dashboard login.
   Set `SECUREMESH_API_TOKEN` before startup to use a persistent token instead.

## 4. Opening the Live Dashboard

The dashboard website (located in the `dashboard/` directory) is automatically hosted by the backend server.

1. Open a modern web browser (Google Chrome or Microsoft Edge).
2. Navigate to: [http://localhost:8000](http://localhost:8000)

## What to Expect
- **Live Traffic:** You will immediately see nodes on the screen with animated lines representing the packets flying between them.
- **Telemetry:** The packet rate, RSSI, and drop counters will update in real-time.
- **Attack Detection:** When Node 4 cycles into an attack mode (like DoS or Blackhole), the Python backend will detect the anomaly, the dashboard will flash a red alert, and the offending node will be visually "Isolated" from the network graph!

---

### Troubleshooting
- **Address already in use:** If the terminal says port 8000 is in use, you likely have another terminal window already running the server. Close it and try again.
- **Permission Denied (COM Port):** This means the Arduino IDE (or another program) is still watching the COM port. Close it!
- **No data on the dashboard:** Make sure the Gateway (Node 1) appears in Windows Device Manager under Ports. The backend retries the configured port after a disconnect.
