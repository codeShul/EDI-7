# PC Attack Simulation and Current Mesh Setup

The current physical mesh contains N1–N4. N1 is the gateway; N2–N4 are legitimate peers. N5 is unavailable. Every board that is present runs the normal mesh-node firmware.

## PC-only attack demonstration

Use the dashboard's **Simulate DoS**, **Simulate replay**, or **Simulate spoofing** control while the backend is in simulated-traffic mode. Select a simulated source node, then click the attack button. The backend produces synthetic dashboard traffic; it does not transmit over ESP-NOW, impersonate a physical node, or run firmware detection. The Random Forest remains in the ESP32 firmware.

Connecting N1 through WebSerial pauses the simulator so the dashboard can display real gateway telemetry. PC attack controls are unavailable while that live telemetry is active.

## Legacy files

`attack-simulation/esp32_attacker/esp32_attacker.ino` and `dashboard/js/attacker_control.js` remain in the repository but are no longer part of the active dashboard workflow. They are retained for manual cleanup or historical recovery.
