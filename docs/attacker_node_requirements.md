# Attacker Node Requirements & Context

The project has two hardware profiles. **Today:** Node 1 gateway, Node 2 legitimate peer, Node 3 attacker. **Original:** Nodes 1–4 legitimate, Node 5 attacker.

## Current control model

The attacker firmware boots idle. It does not pick a target or transmit until the dashboard sends a command over the attacker's separate USB serial connection. For same-PC wired operation, connect Node 1 and Node 3 to two USB data ports; connect Node 2 to power and the mesh as needed.

In the dashboard, connect Node 1 using **Connect USB (WebSerial)** and Node 3 using **Connect attacker USB**. Select an attack, target, duration, and packet interval, then use **Start selected attack** or **Stop attack**. The firmware enforces a maximum duration of 300 seconds and returns to idle when the duration expires.

## Implemented hardware attack modes

- **DoS:** sends repeated frames to the selected target at the selected interval.
- **Replay:** repeats a sequence number to exercise duplicate/replay detection.
- **Spoofing:** changes the packet's claimed sender ID; receivers compare it with the physical source MAC.
- **Unregistered node:** sends under the demo attacker's ID, which has no trusted MAC entry. Receivers distinguish low-rate rogue traffic from repeated sequence numbers and a high-rate window.

The shared frame format and trusted MAC table are in `firmware/common/MeshConfig.h`; attacker implementation is `attack-simulation/esp32_attacker/esp32_attacker.ino`. For today's profile, compile with `ATTACKER_NODE_ID=3`. For the original profile, use `ATTACKER_NODE_ID=5` and register the ESP32-CAM station MAC first.

## Current limits

The backend's isolation is a session-scoped software model. Radio-level quarantine is not implemented, so peers still share the ESP-NOW channel. The dashboard-controlled hardware path is distinct from the legacy dataset simulator and its `--auto-cycle` option; manual attack windows must be labeled from actual start/stop times before use as ML ground truth.
