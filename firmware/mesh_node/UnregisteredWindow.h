#ifndef SECUREMESH_UNREGISTERED_WINDOW_H
#define SECUREMESH_UNREGISTERED_WINDOW_H

#include <Arduino.h>

// Kept in a header because the Arduino .ino preprocessor emits function
// prototypes before sketch-local type declarations.
struct UnregisteredWindow {
    bool used;
    uint8_t mac[6];
    uint32_t started_ms;
    uint16_t packets;
    uint32_t last_seq;
    uint8_t duplicates;
    bool has_seq;
    uint8_t sender_id;
    int32_t rssi_sum;
};

#endif // SECUREMESH_UNREGISTERED_WINDOW_H
