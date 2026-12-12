# Start SecureMesh AI

## Current hardware profile

- **N1:** gateway.
- **N2, N3, N4:** legitimate mesh nodes.
- **N5:** unavailable and not part of the current network.

The normal-node firmware uses the registered station MAC to assign each node ID. The current MACs are in `docs/ESP_mac.txt` and `firmware/common/MeshConfig.h`. Flash `firmware/mesh_node/mesh_node.ino` to N1–N4; N1 remains the gateway. Power all four boards for the mesh to operate.

## PC-only attack demonstration

The dashboard's **Simulate DoS**, **Simulate replay**, and **Simulate spoofing** controls generate synthetic traffic in the PC simulator. They do not transmit ESP-NOW packets or test the firmware IDS. The Random Forest and runtime detection remain on the ESP32 firmware; the PC simulator does not run an IDS model.

Start the backend from the project root in PowerShell:

```powershell
$env:SECUREMESH_ROLE_PROFILE="current"
$env:SECUREMESH_SIMULATE="1"
$env:SECUREMESH_SIMULATOR_START_PAUSED="0"
python -m uvicorn backend.server:app --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Keep **Connect USB (WebSerial)** disconnected during PC simulation; connecting the gateway pauses synthetic traffic and disables the simulated attack controls.

## Live hardware monitoring

To display real mesh telemetry, keep `SECUREMESH_SIMULATE="1"`, set `SECUREMESH_SIMULATOR_START_PAUSED="1"`, start the backend, then connect N1 with **Connect USB (WebSerial)** and select its COM port. N2–N4 only need power to join the radio mesh. PC attack simulation is unavailable while the simulator is paused for gateway telemetry. This mode displays firmware-authored reports; it does not send attack traffic.

## Current limitation

The old hardware attacker sketch and its USB-control script are inactive. PC-generated attacks are dashboard simulations only. To test firmware detection with real attack packets, a separate packet-generation mechanism would be required; no node is currently assigned that role.
