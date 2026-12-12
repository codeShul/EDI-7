#ifndef MESH_CONFIG_H
#define MESH_CONFIG_H

#include <Arduino.h>

// ---------------------------------------------------------
// 1. Network Packet Structure
// ---------------------------------------------------------
// Packed 26-byte wire format shared identically across nodes and attacker.
#pragma pack(push, 1)
typedef struct __attribute__((packed)) network_packet {
    uint8_t sender_id;         // Node ID (1 to 5)
    uint8_t target_id;         // Intended recipient Node ID (1 = Gateway)
    uint32_t seq_num;          // Monotonic sequence number (prevents replays)
    uint8_t packet_type;       // 0: DATA, 1: HEARTBEAT, 2: ROUTE_SYNC
    uint8_t ttl;               // Time-to-Live (Hop count limit)
    uint16_t checksum;         // Integrity checksum (excludes mutable ttl)
    uint8_t dummy_payload[16]; // Sensor / telemetry payload bytes
} network_packet;
#pragma pack(pop)

// Compute deterministic 16-bit integrity checksum over immutable header fields + payload.
// Excludes `ttl` so intermediate relays can decrement TTL without invalidating integrity.
inline uint16_t compute_packet_checksum(const network_packet& pkt) {
    uint32_t sum = (uint32_t)pkt.sender_id * 31U
                 + (uint32_t)pkt.target_id * 17U
                 + pkt.seq_num
                 + (uint32_t)pkt.packet_type * 13U;
    for (int i = 0; i < 16; i++) {
        sum += (uint32_t)pkt.dummy_payload[i] * (uint32_t)(i + 1);
    }
    return (uint16_t)((sum ^ (sum >> 16)) & 0xFFFFU);
}

// ---------------------------------------------------------
// 2. Hardcoded Node Configuration & Optional Encryption
// ---------------------------------------------------------
#define GATEWAY_ID 1           // USB gateway for periodic peer heartbeats
#define INITIAL_TTL 4          // Initial hop count on origination
#define MAX_NODE_ID 5          // Address table bound; Node 5 is the attacker
#define TODAY_ATTACKER_ID 3
#define PLANNED_ATTACKER_ID 5

// Five-board setup: Nodes 1-4 are legitimate mesh members; Node 5 is the
// dashboard-controlled attacker and is intentionally not a trusted peer.
// Set to 0 only when switching back to the three-board demo profile.
#ifndef SECUREMESH_PROFILE_ORIGINAL
#define SECUREMESH_PROFILE_ORIGINAL 1
#endif

// Set to 1 once all legitimate peers are flashed with matching PMK/LMK keys
#define ENABLE_ESPNOW_ENCRYPTION 0
static const uint8_t ESPNOW_PMK[16] = { 'S','e','c','u','r','e','M','e','s','h','P','M','K','0','0','1' };
static const uint8_t ESPNOW_LMK[16] = { 'S','e','c','u','r','e','M','e','s','h','L','M','K','0','0','1' };

// Array of known MAC addresses in the mesh (Index corresponds to NODE_ID)
// Index 0 is empty. Index 1 = ESP 1, Index 2 = ESP 2, etc.
const uint8_t mesh_macs[6][6] = {
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // Node 0 (Null)
    {0x68, 0x09, 0x47, 0x86, 0x31, 0xD0}, // Node 1 (ESP 1)
    {0x1C, 0xC3, 0xAB, 0xB3, 0xC4, 0xA8}, // Node 2 (ESP 2)
    {0x8C, 0x94, 0xDF, 0x7C, 0xCC, 0x84}, // Node 3 (ESP 3)
    {0x70, 0x4B, 0xCA, 0x46, 0x79, 0xF4}, // Node 4 (ESP 4)
    {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}  // Node 5 (ESP32-CAM attacker; untrusted by design)
};

inline bool is_mesh_participant(uint8_t id) {
    if (id < 1 || id > MAX_NODE_ID) return false;
#if SECUREMESH_PROFILE_ORIGINAL
    if (id > 4) return false;
#else
    if (id > 2) return false;
#endif
    return mesh_macs[id][0] != 0x00 && mesh_macs[id][0] != 0xFF;
}

#endif // MESH_CONFIG_H
