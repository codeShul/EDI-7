#include <WiFi.h>
#include <esp_now.h>
#include <math.h>
#include "../common/MeshConfig.h"
#include "../common/TelemetryEngine.h"
#include "../common/TinyMLModel.h"

uint32_t current_seq_num = 1;
unsigned long last_telemetry_time = 0;

// Store last sent packet info so OnDataSent can print the unified JSON
volatile uint8_t last_sent_hop = 0;
volatile uint8_t last_sent_dst = 0;
volatile uint32_t last_sent_seq = 0;
volatile uint8_t last_sent_ttl = 0;
unsigned long last_l2_alert_ms = 0;

bool is_known_mac_for_id(uint8_t id, const uint8_t *mac) {
    if (mac == nullptr || id < 1 || id > MAX_NODE_ID) return false;
    if (mesh_macs[id][0] == 0xFF || mesh_macs[id][0] == 0x00) return false;
    return memcmp(mac, mesh_macs[id], 6) == 0;
}

bool is_registered_id(uint8_t id) {
    if (id < 1 || id > MAX_NODE_ID) return false;
    return mesh_macs[id][0] != 0xFF && mesh_macs[id][0] != 0x00;
}

// The ONE universal JSON print function
void print_json(const char* type, int src, int dst, int seq, const char* pkt_type, 
                int ttl, int rssi, int receiver, int hop, const char* action, 
                const char* delivery, int rate, int avg_rssi, int drops, const char* threat) {
    Serial.printf("{\"type\":\"%s\",\"src\":%d,\"dst\":%d,\"seq\":%d,\"pkt_type\":\"%s\","
                  "\"ttl\":%d,\"rssi\":%d,\"receiver\":%d,\"hop\":%d,\"action\":\"%s\","
                  "\"delivery\":\"%s\",\"rate\":%d,\"avg_rssi\":%d,\"drops\":%d,\"threat\":\"%s\"}\n",
                  type, src, dst, seq, pkt_type, ttl, rssi, receiver, hop, action, delivery, rate, avg_rssi, drops, threat);
}

// ---------------------------------------------------------
// CALLBACK: When data is sent
// ---------------------------------------------------------
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
void OnDataSent(const wifi_tx_info_t *mac_addr, esp_now_send_status_t status) {
#else
void OnDataSent(const uint8_t *mac_addr, esp_now_send_status_t status) {
#endif
    const char* result = (status == ESP_NOW_SEND_SUCCESS) ? "SUCCESS" : "FAIL";
    print_json("TX", NODE_ID, last_sent_dst, last_sent_seq, "DATA", 
               last_sent_ttl, 0, NODE_ID, last_sent_hop, "SENT", result, 0, 0, 0, "");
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

    // Reject unregistered sender IDs as ROGUE_NODE (rate-limited alert)
    if (!is_registered_id(pkt.sender_id)) {
        unsigned long now_ms = millis();
        if (now_ms - last_l2_alert_ms >= 1000) {
            last_l2_alert_ms = now_ms;
            print_json("ALERT", pkt.sender_id, NODE_ID, pkt.seq_num, "DATA",
                       pkt.ttl, rssi, NODE_ID, 0, "DETECTED", "", 0, rssi, 0, "ROGUE_NODE");
        }
        return;
    }

    // Bounds check relay destination before indexing mesh_macs[]
    if (pkt.target_id < 1 || pkt.target_id > MAX_NODE_ID) {
        return;
    }

    // Layer-2 physical MAC-to-sender_id verification on direct (first-hop) packets
    bool is_direct = (pkt.ttl >= INITIAL_TTL);
    bool mac_mismatch = is_direct && !is_known_mac_for_id(pkt.sender_id, src_mac);
    if (mac_mismatch) {
        unsigned long now_ms = millis();
        if (now_ms - last_l2_alert_ms >= 1000) {
            last_l2_alert_ms = now_ms;
            print_json("ALERT", pkt.sender_id, NODE_ID, pkt.seq_num, "DATA",
                       pkt.ttl, rssi, NODE_ID, 0, "DETECTED", "", 0, rssi, 0, "SPOOFING");
        }
    }

    update_telemetry(pkt.sender_id, pkt.seq_num, rssi);

    bool is_final = (pkt.target_id == NODE_ID);
    const char* action = mac_mismatch ? "SPOOF_FLAGGED" : (is_final ? "CONSUMED" : (pkt.ttl > 0 ? "RELAYING" : "TTL_EXPIRED"));
    const char* pkt_type = (pkt.packet_type == 0) ? "DATA" : (pkt.packet_type == 1) ? "HEARTBEAT" : "ROUTE_SYNC";

    print_json("RX", pkt.sender_id, pkt.target_id, pkt.seq_num, pkt_type, 
               pkt.ttl, rssi, NODE_ID, 0, action, "", 0, 0, 0, mac_mismatch ? "SPOOFING" : "");

    if (!is_final && pkt.ttl > 0 && !mac_mismatch) {
        pkt.ttl--;
        last_sent_hop = pkt.target_id;
        last_sent_dst = pkt.target_id;
        last_sent_seq = pkt.seq_num;
        last_sent_ttl = pkt.ttl;
        esp_now_send(mesh_macs[pkt.target_id], (uint8_t *) &pkt, sizeof(pkt));
    } 
}

// ---------------------------------------------------------
// SETUP
// ---------------------------------------------------------
void setup() {
    Serial.begin(115200);
    WiFi.mode(WIFI_STA);
    init_telemetry();

    if (esp_now_init() != ESP_OK) return;

    #if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
        esp_now_register_send_cb(OnDataSent);
    #else
        esp_now_register_send_cb(OnDataSent);
    #endif
    
    esp_now_register_recv_cb(OnDataRecv);

    #if ENABLE_ESPNOW_ENCRYPTION
        esp_now_set_pmk(ESPNOW_PMK);
    #endif

    for (int i = 1; i <= MAX_NODE_ID; i++) {
        if (i == NODE_ID || mesh_macs[i][0] == 0xFF || mesh_macs[i][0] == 0x00) continue; 
        esp_now_peer_info_t peerInfo = {};
        memcpy(peerInfo.peer_addr, mesh_macs[i], 6);
        peerInfo.channel = 0;  
        #if ENABLE_ESPNOW_ENCRYPTION
            peerInfo.encrypt = true;
            memcpy(peerInfo.lmk, ESPNOW_LMK, 16);
        #else
            peerInfo.encrypt = false;
        #endif
        esp_now_add_peer(&peerInfo);
    }
}

// ---------------------------------------------------------
// MAIN LOOP
// ---------------------------------------------------------
void loop() {
    unsigned long current_time = millis();
    
    if (current_time - last_telemetry_time >= 1000) {
        last_telemetry_time = current_time;
        // Print telemetry using the same unified JSON schema
        for (int i = 1; i <= 5; i++) {
            if (telemetry_table[i].packets_received > 0) {
                int avg_rssi = telemetry_table[i].rssi_sum / telemetry_table[i].packets_received;
                uint32_t rate = telemetry_table[i].packets_received;
                uint32_t drops = telemetry_table[i].dropped_packets;
                
                print_json("TELEMETRY", i, NODE_ID, 0, "", 
                           0, avg_rssi, NODE_ID, 0, "", "", rate, avg_rssi, drops, "");

                // On-device TinyML classification using adaptive baselines
                float avg_rssi_f = (float)telemetry_table[i].rssi_sum / (float)telemetry_table[i].packets_received;
                float active_limit = (telemetry_table[i].baseline_samples < 5)
                    ? 30.0f
                    : fmaxf(10.0f, telemetry_table[i].rate_ema * 3.0f);
                float rate_ratio = (float)rate / active_limit;
                float rssi_delta = (telemetry_table[i].baseline_samples > 0)
                    ? fabsf(avg_rssi_f - telemetry_table[i].rssi_ema)
                    : 0.0f;

                float ml_conf = 0.0f;
                int threat_cls = tinyml_predict_with_conf(
                    (float)rate,
                    rate_ratio,
                    (float)telemetry_table[i].duplicate_count,
                    (float)telemetry_table[i].window_drops,
                    rssi_delta,
                    1.0f,
                    &ml_conf
                );

                if (threat_cls != TINYML_NORMAL && ml_conf >= 0.70f) {
                    print_json("ALERT", i, NODE_ID, 0, "",
                               0, avg_rssi, NODE_ID, 0, "DETECTED", "", rate, avg_rssi, drops, tinyml_threat_name(threat_cls));
                } else {
                    if (telemetry_table[i].baseline_samples == 0) {
                        telemetry_table[i].rate_ema = (float)rate;
                        telemetry_table[i].rssi_ema = avg_rssi_f;
                    } else {
                        telemetry_table[i].rate_ema = 0.85f * telemetry_table[i].rate_ema + 0.15f * (float)rate;
                        telemetry_table[i].rssi_ema = 0.70f * telemetry_table[i].rssi_ema + 0.30f * avg_rssi_f;
                    }
                    telemetry_table[i].baseline_samples++;
                }

                telemetry_table[i].packets_received = 0;
                telemetry_table[i].rssi_sum = 0;
                telemetry_table[i].duplicate_count = 0;
                telemetry_table[i].window_drops = 0;
            }
        }
    }

    if (random(0, 100) < 5) {
        int target = random(1, 4); 
        while(target == NODE_ID) target = random(1, 4);
        
        int next_hop = random(1, 4);
        while(next_hop == NODE_ID) next_hop = random(1, 4);

        network_packet pkt = {};
        pkt.sender_id = NODE_ID;
        pkt.target_id = target;
        pkt.seq_num = current_seq_num++;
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

        last_sent_hop = next_hop;
        last_sent_dst = target;
        last_sent_seq = pkt.seq_num;
        last_sent_ttl = pkt.ttl;

        esp_now_send(mesh_macs[next_hop], (uint8_t *) &pkt, sizeof(pkt));
    }
    
    delay(50);
}
