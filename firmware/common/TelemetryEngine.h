#ifndef TELEMETRY_ENGINE_H
#define TELEMETRY_ENGINE_H

#include <Arduino.h>

// Structure to hold rolling telemetry data for a specific peer
struct PeerTelemetry {
    uint32_t packets_received; // Count of packets in the last 1 second
    int32_t  rssi_sum;         // Sum of RSSI for averaging
    uint32_t direct_packets;   // Frames received directly from the claimed sender
    int32_t  direct_rssi_sum;  // Direct-link RSSI, excluding relay transmitters
    uint32_t last_seq_num;     // The last sequence number we saw
    uint32_t dropped_packets;  // Running total of missing sequence numbers
    uint32_t duplicate_count;  // Repeated or backwards sequence numbers in current 1s window
    uint32_t window_drops;     // Sequence gaps observed in current 1s window
    float    rate_ema;         // Exponential moving average of normal packet rate
    float    rssi_ema;         // Exponential moving average of normal RSSI
    uint16_t baseline_samples; // Number of normal 1s windows observed
    uint16_t rssi_baseline_samples; // Normal windows with direct-link RSSI
};

// Global telemetry table (Indexes 1 to 5 correspond to Node IDs)
PeerTelemetry telemetry_table[6];

// Call this in setup() to ensure RAM is cleanly zeroed
void init_telemetry() {
    memset(telemetry_table, 0, sizeof(telemetry_table));
}

// Call this inside OnDataRecv to update the running stats
void update_telemetry(uint8_t sender_id, uint32_t seq_num, int rssi, bool is_direct) {
    if (sender_id < 1 || sender_id > 5) return; // Ignore invalid IDs

    telemetry_table[sender_id].packets_received++;
    telemetry_table[sender_id].rssi_sum += rssi;
    if (is_direct) {
        telemetry_table[sender_id].direct_packets++;
        telemetry_table[sender_id].direct_rssi_sum += rssi;
    }

    // Detect Replay Attacks (duplicate or backwards sequence number)
    if (telemetry_table[sender_id].last_seq_num > 0 && seq_num <= telemetry_table[sender_id].last_seq_num) {
        telemetry_table[sender_id].duplicate_count++;
    }

    // A sender's counter is shared across all destinations. Gaps observed at
    // one receiver therefore cannot be interpreted as dropped packets.

    if (seq_num > telemetry_table[sender_id].last_seq_num) {
        telemetry_table[sender_id].last_seq_num = seq_num;
    }
}

// Call this every 1000ms in the main loop to dump and reset the rolling window
void process_telemetry_window(uint8_t my_node_id, bool is_gateway) {
    for (int i = 1; i <= 5; i++) {
        if (telemetry_table[i].packets_received > 0) {
            
            // Calculate features for the ML model
            int avg_rssi = telemetry_table[i].rssi_sum / telemetry_table[i].packets_received;
            uint32_t rate = telemetry_table[i].packets_received; // Packets Per Second
            uint32_t drops = telemetry_table[i].dropped_packets;

            // If we are the Gateway, output this clean telemetry JSON for the teammate's website/AI
            if (is_gateway) {
                Serial.printf("{\"telemetry\": true, \"reporter\": %d, \"target\": %d, \"rate\": %d, \"avg_rssi\": %d, \"drops\": %d}\n",
                              my_node_id, i, rate, avg_rssi, drops);
            }

            // Reset the 1-second rolling window counters
            telemetry_table[i].packets_received = 0;
            telemetry_table[i].rssi_sum = 0;
            telemetry_table[i].direct_packets = 0;
            telemetry_table[i].direct_rssi_sum = 0;
            // Note: We DO NOT reset last_seq_num or dropped_packets, as those span across windows.
        }
    }
}

#endif // TELEMETRY_ENGINE_H
