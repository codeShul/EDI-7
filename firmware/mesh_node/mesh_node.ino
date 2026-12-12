#include <WiFi.h>
#include <esp_mac.h>
#include <Preferences.h>
#include <esp_now.h>
#include <math.h>
#include "UnregisteredWindow.h"
#include "../common/MeshConfig.h"
#include "../common/TelemetryEngine.h"
#include "../common/FirmwareIDS.h"

uint8_t node_id = 0;
bool radio_ready = false;
unsigned long last_heartbeat_time = 0;
SemaphoreHandle_t tx_available;
portMUX_TYPE telemetry_lock = portMUX_INITIALIZER_UNLOCKED;

// Reserve sequence numbers in flash in blocks so a reboot cannot reuse a frame.
Preferences sequence_store;
uint32_t next_seq = 0;
uint32_t reserved_end = 0;

bool assign_sequence(network_packet& pkt) {
    if (next_seq == reserved_end) {
        const uint32_t block_size = 4096;
        if (reserved_end > UINT32_MAX - block_size ||
            sequence_store.putUInt("end", reserved_end + block_size) != sizeof(uint32_t)) {
            Serial.println("Could not reserve mesh sequence numbers");
            return false;
        }
        reserved_end += block_size;
    }
    pkt.seq_num = next_seq++;
    return true;
}
unsigned long last_telemetry_time = 0;

// Store last sent packet info so OnDataSent can print the unified JSON
const char* last_sent_type = "DATA";
uint8_t last_sent_hop = 0;
uint8_t last_sent_dst = 0;
uint32_t last_sent_seq = 0;
uint8_t last_sent_ttl = 0;
unsigned long last_l2_alert_ms = 0;

// Track unregistered transmitters long enough to distinguish a flood or replay
// from an ordinary rogue-node frame. One attacker board is expected in the demo.
static const uint8_t UNREGISTERED_WINDOW_COUNT = 4;
UnregisteredWindow unregistered_windows[UNREGISTERED_WINDOW_COUNT] = {};

bool is_known_mac_for_id(uint8_t id, const uint8_t *mac) {
    if (mac == nullptr || !is_mesh_participant(id)) return false;
    return memcmp(mac, mesh_macs[id], 6) == 0;
}

bool is_registered_id(uint8_t id) {
    return is_mesh_participant(id);
}

uint8_t random_mesh_peer_excluding(uint8_t excluded_id) {
    uint8_t candidates[MAX_NODE_ID];
    uint8_t count = 0;
    for (uint8_t id = 1; id <= MAX_NODE_ID; ++id) {
        if (id != excluded_id && is_mesh_participant(id)) candidates[count++] = id;
    }
    return count == 0 ? 0 : candidates[random(0, count)];
}

// The ONE universal JSON print function
void print_json(const char* type, int src, int dst, uint32_t seq, const char* pkt_type,
                int ttl, int rssi, int receiver, int hop, const char* action,
                const char* delivery, int rate, int avg_rssi, int drops, const char* threat) {
    Serial.printf("{\"type\":\"%s\",\"src\":%d,\"dst\":%d,\"seq\":%u,\"pkt_type\":\"%s\","
                  "\"ttl\":%d,\"rssi\":%d,\"receiver\":%d,\"hop\":%d,\"action\":\"%s\","
                  "\"delivery\":\"%s\",\"rate\":%d,\"avg_rssi\":%d,\"drops\":%d,\"threat\":\"%s\"}\n",
                  type, src, dst, seq, pkt_type, ttl, rssi, receiver, hop, action, delivery, rate, avg_rssi, drops, threat);
}

UnregisteredWindow *window_for_unregistered_mac(const uint8_t *mac, uint32_t now_ms) {
    if (mac == nullptr) return nullptr;
    UnregisteredWindow *available = nullptr;
    for (uint8_t i = 0; i < UNREGISTERED_WINDOW_COUNT; ++i) {
        if (unregistered_windows[i].used && memcmp(unregistered_windows[i].mac, mac, 6) == 0) {
            return &unregistered_windows[i];
        }
        if (!unregistered_windows[i].used && available == nullptr) available = &unregistered_windows[i];
    }
    if (available == nullptr) available = &unregistered_windows[now_ms % UNREGISTERED_WINDOW_COUNT];
    memset(available, 0, sizeof(*available));
    available->used = true;
    memcpy(available->mac, mac, 6);
    available->started_ms = now_ms;
    return available;
}

void emit_unregistered_alert(uint8_t sender_id, uint32_t seq, int rssi, const char *threat) {
    unsigned long now_ms = millis();
    if (now_ms - last_l2_alert_ms < 250) return;
    last_l2_alert_ms = now_ms;
    print_json("ALERT", sender_id, node_id, seq, "MODEL", INITIAL_TTL, rssi,
               node_id, 0, "DETECTED", "", 0, rssi, 0, threat);
}

void evaluate_unregistered_frame(const network_packet& pkt, int rssi, const uint8_t *src_mac) {
    portENTER_CRITICAL(&telemetry_lock);
    UnregisteredWindow *window = window_for_unregistered_mac(src_mac, millis());
    if (window != nullptr) {
        if (window->packets < UINT16_MAX) {
            ++window->packets;
            window->rssi_sum += rssi;
        }
        if (window->has_seq && pkt.seq_num <= window->last_seq && window->duplicates < UINT8_MAX) {
            ++window->duplicates;
        }
        if (!window->has_seq || pkt.seq_num > window->last_seq) window->last_seq = pkt.seq_num;
        window->has_seq = true;
        window->sender_id = pkt.sender_id;
    }
    portEXIT_CRITICAL(&telemetry_lock);
}

void process_unregistered_windows() {
    for (uint8_t i = 0; i < UNREGISTERED_WINDOW_COUNT; ++i) {
        portENTER_CRITICAL(&telemetry_lock);
        UnregisteredWindow snapshot = unregistered_windows[i];
        unregistered_windows[i].packets = 0;
        unregistered_windows[i].duplicates = 0;
        unregistered_windows[i].rssi_sum = 0;
        portEXIT_CRITICAL(&telemetry_lock);
        if (!snapshot.used || snapshot.packets == 0) continue;

        int avg_rssi = snapshot.rssi_sum / snapshot.packets;
        float confidence = 0.0f;
        // Unknown senders have no trusted baseline. Use the cold-start limit
        // from the registered-peer path until a trustworthy baseline exists.
        int threat = firmware_predict_with_conf(snapshot.packets, snapshot.packets / 30.0f,
                                               snapshot.duplicates, 0.0f, 0.0f, 0.0f,
                                               &confidence);
        if (threat != TINYML_NORMAL && confidence >= 0.70f) {
            emit_unregistered_alert(snapshot.sender_id, snapshot.last_seq, avg_rssi,
                                    tinyml_threat_name(threat));
        }
    }
}

// ---------------------------------------------------------
// CALLBACK: When data is sent
// ---------------------------------------------------------
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 5, 0)
void OnDataSent(const wifi_tx_info_t *mac_addr, esp_now_send_status_t status) {
#else
void OnDataSent(const uint8_t *mac_addr, esp_now_send_status_t status) {
#endif
    const char* result = (status == ESP_NOW_SEND_SUCCESS) ? "SUCCESS" : "FAIL";
    print_json("TX", node_id, last_sent_dst, last_sent_seq, last_sent_type,
               last_sent_ttl, 0, node_id, last_sent_hop, "SENT", result, 0, 0, 0, "");
    xSemaphoreGive(tx_available);
}

void send_packet(const network_packet& pkt, uint8_t hop) {
    const char* type = pkt.packet_type == 1 ? "HEARTBEAT" : (pkt.packet_type == 2 ? "ROUTE_SYNC" : "DATA");
    if (!is_mesh_participant(pkt.target_id) || !is_mesh_participant(hop)) {
        print_json("TX", node_id, pkt.target_id, pkt.seq_num, type, pkt.ttl, 0,
                   node_id, hop, "REJECTED", "FAIL", 0, 0, 0, "INVALID_MESH_DESTINATION");
        return;
    }
    if (xSemaphoreTake(tx_available, 0) == pdTRUE) {
        last_sent_hop = hop;
        last_sent_dst = pkt.target_id;
        last_sent_seq = pkt.seq_num;
        last_sent_ttl = pkt.ttl;
        last_sent_type = type;
        if (esp_now_send(mesh_macs[hop], (const uint8_t*)&pkt, sizeof(pkt)) == ESP_OK) return;
        xSemaphoreGive(tx_available);
    }
    print_json("TX", node_id, pkt.target_id, pkt.seq_num, type, pkt.ttl, 0,
               node_id, hop, "SEND_ERROR", "FAIL", 0, 0, 0, "");
}

// ---------------------------------------------------------
// CALLBACK: When data is received
// ---------------------------------------------------------
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
void OnDataRecv(const esp_now_recv_info_t *recv_info, const uint8_t *incomingData, int len) {
    int rssi = (recv_info && recv_info->rx_ctrl) ? recv_info->rx_ctrl->rssi : -50;
    const uint8_t *src_mac = recv_info ? recv_info->src_addr : nullptr;
#else
void OnDataRecv(const uint8_t * mac_addr, const uint8_t *incomingData, int len) {
    int rssi = -50;
    const uint8_t *src_mac = mac_addr;
#endif

    // Guard against truncated/oversized frames (buffer-overflow / underflow safety)
    if (incomingData == nullptr || len != (int)sizeof(network_packet)) {
        return;
    }

    network_packet pkt;
    memcpy(&pkt, incomingData, sizeof(pkt));

    // Verify integrity checksum before trusting header fields or relaying
    if (pkt.checksum != compute_packet_checksum(pkt)) {
        return;
    }

    // Reject unregistered IDs, but measure their short-window traffic first so
    // the demo can distinguish a flood/replay from a low-rate rogue frame.
    if (!is_mesh_participant(pkt.target_id)) return;
    if (!is_registered_id(pkt.sender_id)) {
        evaluate_unregistered_frame(pkt, rssi, src_mac);
        return;
    }

    // Layer-2 physical MAC-to-sender_id verification on direct (first-hop) packets
    bool is_direct = (pkt.ttl >= INITIAL_TTL);
    bool mac_mismatch = is_direct && !is_known_mac_for_id(pkt.sender_id, src_mac);
    if (mac_mismatch) {
        unsigned long now_ms = millis();
        if (now_ms - last_l2_alert_ms >= 1000) {
            last_l2_alert_ms = now_ms;
            print_json("ALERT", pkt.sender_id, node_id, pkt.seq_num, "MAC_CHECK",
                       pkt.ttl, rssi, node_id, 0, "DETECTED", "", 0, rssi, 0, "SPOOFING");
        }
    }

    if (mac_mismatch) return;
    portENTER_CRITICAL(&telemetry_lock);
    update_telemetry(pkt.sender_id, pkt.seq_num, rssi, is_direct);
    portEXIT_CRITICAL(&telemetry_lock);

    bool is_final = (pkt.target_id == node_id);
    const char* action = is_final ? "CONSUMED" : (pkt.ttl > 0 ? "RELAYING" : "TTL_EXPIRED");
    const char* pkt_type = (pkt.packet_type == 0) ? "DATA" : (pkt.packet_type == 1) ? "HEARTBEAT" : "ROUTE_SYNC";

    print_json("RX", pkt.sender_id, pkt.target_id, pkt.seq_num, pkt_type,
               pkt.ttl, rssi, node_id, 0, action, "", 0, 0, 0, "");

    if (!is_final && pkt.ttl > 0) {
        pkt.ttl--;
        send_packet(pkt, pkt.target_id);
    }
}

// ---------------------------------------------------------
// SETUP
// ---------------------------------------------------------
void setup() {
    Serial.begin(115200);
    WiFi.mode(WIFI_STA);
    init_telemetry();

    uint8_t mac[6];
    if (esp_read_mac(mac, ESP_MAC_WIFI_STA) != ESP_OK) {
        Serial.println("Could not read station MAC");
        return;
    }
    for (int id = 1; id <= MAX_NODE_ID; ++id) {
        if (is_known_mac_for_id(id, mac)) node_id = id;
    }
    if (node_id == 0) {
        Serial.printf("Unregistered station MAC %02X:%02X:%02X:%02X:%02X:%02X. Check MeshConfig.h.\n",
                      mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        return;
    }
    tx_available = xSemaphoreCreateBinary();
    if (!tx_available || esp_now_init() != ESP_OK ||
        esp_now_register_send_cb(OnDataSent) != ESP_OK ||
        esp_now_register_recv_cb(OnDataRecv) != ESP_OK) {
        Serial.println("ESP-NOW initialization failed");
        return;
    }
    xSemaphoreGive(tx_available);
    #if ENABLE_ESPNOW_ENCRYPTION
        esp_now_set_pmk(ESPNOW_PMK);
    #endif

    for (int i = 1; i <= MAX_NODE_ID; i++) {
        if (i == node_id || !is_mesh_participant(i)) continue;
        esp_now_peer_info_t peerInfo = {};
        memcpy(peerInfo.peer_addr, mesh_macs[i], 6);
        peerInfo.channel = 0;
        #if ENABLE_ESPNOW_ENCRYPTION
            peerInfo.encrypt = true;
            memcpy(peerInfo.lmk, ESPNOW_LMK, 16);
        #else
            peerInfo.encrypt = false;
        #endif
        if (esp_now_add_peer(&peerInfo) != ESP_OK) {
            Serial.printf("Failed to register peer %d\n", i);
            return;
        }
    }
    if (!sequence_store.begin("mesh-seq", false)) {
        Serial.println("Could not open mesh sequence storage");
        return;
    }
    next_seq = reserved_end = sequence_store.getUInt("end", 1);
    radio_ready = true;
    Serial.printf("Mesh node %u ready, gateway %u\n", node_id, GATEWAY_ID);
}

// ---------------------------------------------------------
// MAIN LOOP
// ---------------------------------------------------------
void loop() {
    if (!radio_ready) { delay(1000); return; }
    unsigned long current_time = millis();

    if (current_time - last_telemetry_time >= 1000) {
        last_telemetry_time = current_time;
        process_unregistered_windows();
        // Print telemetry using the same unified JSON schema
        for (int i = 1; i <= 5; i++) {
            portENTER_CRITICAL(&telemetry_lock);
            auto& peer = telemetry_table[i];
            uint32_t rate = peer.packets_received;
            int32_t rssi_sum = peer.rssi_sum;
            uint32_t direct_packets = peer.direct_packets;
            int32_t direct_rssi_sum = peer.direct_rssi_sum;
            uint32_t drops = peer.dropped_packets;
            uint32_t duplicates = peer.duplicate_count;
            uint32_t window_drops = peer.window_drops;
            peer.packets_received = 0;
            peer.rssi_sum = 0;
            peer.direct_packets = 0;
            peer.direct_rssi_sum = 0;
            peer.duplicate_count = 0;
            peer.window_drops = 0;
            portEXIT_CRITICAL(&telemetry_lock);
            if (rate > 0) {
                float avg_rssi_f = (float)rssi_sum / rate;
                int avg_rssi = (int)avg_rssi_f;
                print_json("TELEMETRY", i, node_id, 0, "", 0, avg_rssi, node_id,
                           0, "", "", rate, avg_rssi, drops, "");
                float active_limit = (peer.baseline_samples < 5)
                    ? 30.0f
                    : fmaxf(10.0f, peer.rate_ema * 3.0f);
                float rate_ratio = (float)rate / active_limit;
                float direct_rssi = direct_packets ? (float)direct_rssi_sum / direct_packets : 0.0f;
                float rssi_delta = (direct_packets && peer.rssi_baseline_samples > 0)
                    ? fabsf(direct_rssi - peer.rssi_ema)
                    : 0.0f;

                float ml_conf = 0.0f;
                int threat_cls = firmware_predict_with_conf(
                    (float)rate,
                    rate_ratio,
                    (float)duplicates,
                    (float)window_drops,
                    rssi_delta,
                    1.0f,
                    &ml_conf
                );

                if (threat_cls != TINYML_NORMAL && ml_conf >= 0.70f) {
                    print_json("ALERT", i, node_id, 0, "MODEL",
                               0, avg_rssi, node_id, 0, "DETECTED", "", rate, avg_rssi, drops, tinyml_threat_name(threat_cls));
                } else {
                    if (peer.baseline_samples == 0) {
                        peer.rate_ema = (float)rate;
                    } else {
                        peer.rate_ema = 0.85f * peer.rate_ema + 0.15f * (float)rate;
                    }
                    if (peer.baseline_samples < UINT16_MAX) peer.baseline_samples++;
                    if (direct_packets) {
                        peer.rssi_ema = peer.rssi_baseline_samples == 0
                            ? direct_rssi
                            : 0.70f * peer.rssi_ema + 0.30f * direct_rssi;
                        if (peer.rssi_baseline_samples < UINT16_MAX) peer.rssi_baseline_samples++;
                    }
                }

            }
        }
    }

    if (node_id != GATEWAY_ID && current_time - last_heartbeat_time >= 3000) {
        last_heartbeat_time = current_time;
        network_packet heartbeat = {};
        heartbeat.sender_id = node_id;
        heartbeat.target_id = GATEWAY_ID;
        if (!assign_sequence(heartbeat)) return;
        heartbeat.packet_type = 1;
        heartbeat.ttl = INITIAL_TTL;
        heartbeat.checksum = compute_packet_checksum(heartbeat);
        send_packet(heartbeat, GATEWAY_ID);
    } else if (random(0, 100) < 5) {
        uint8_t target = random_mesh_peer_excluding(node_id);
        uint8_t next_hop = random_mesh_peer_excluding(node_id);
        if (target == 0 || next_hop == 0) return;

        network_packet pkt = {};
        pkt.sender_id = node_id;
        pkt.target_id = target;
        if (!assign_sequence(pkt)) return;
        pkt.packet_type = 0;
        pkt.ttl = INITIAL_TTL;

        // Structured sensor/health payload (uptime_ms, free_heap_kb, simulated env bytes)
        uint32_t up_ms = millis();
        uint16_t heap_kb = (uint16_t)(ESP.getFreeHeap() / 1024U);
        pkt.dummy_payload[0] = (uint8_t)(up_ms & 0xFF);
        pkt.dummy_payload[1] = (uint8_t)((up_ms >> 8) & 0xFF);
        pkt.dummy_payload[2] = (uint8_t)(heap_kb & 0xFF);
        pkt.dummy_payload[3] = (uint8_t)((heap_kb >> 8) & 0xFF);
        pkt.dummy_payload[4] = (uint8_t)(24 + random(0, 6)); // temp C
        pkt.dummy_payload[5] = (uint8_t)(45 + random(0, 15)); // humidity %
        for (int i = 6; i < 16; i++) pkt.dummy_payload[i] = (uint8_t)random(0, 255);
        pkt.checksum = compute_packet_checksum(pkt);

        send_packet(pkt, next_hop);
    }

    delay(50);
}
