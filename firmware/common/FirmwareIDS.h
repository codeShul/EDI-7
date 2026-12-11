#ifndef SECUREMESH_FIRMWARE_IDS_H
#define SECUREMESH_FIRMWARE_IDS_H

#include "TinyMLModel.h"
#include "ForestModel.h"

// The feature order is shared with ml/training/generate_dataset.py.
inline int firmware_predict_with_conf(float packet_rate, float rate_ratio,
                                      float duplicate_count, float sequence_anomalies,
                                      float rssi_delta, float is_known_node,
                                      float* confidence) {
    const float features[6] = {packet_rate, rate_ratio, duplicate_count,
                               sequence_anomalies, rssi_delta, is_known_node};
    return forest_predict(features, confidence);
}

#endif // SECUREMESH_FIRMWARE_IDS_H
