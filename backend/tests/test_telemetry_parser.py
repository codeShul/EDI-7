import unittest

from backend.telemetry.telemetry_parser import PacketAggregator


class ReplayWindowTests(unittest.TestCase):
    def test_old_replay_is_not_accepted_as_new(self):
        aggregator = PacketAggregator()
        for seq in range(1, 71):
            aggregator.ingest({"src": 1, "dst": 3, "seq": seq, "ttl": 4})
        result = aggregator.ingest({"src": 1, "dst": 3, "seq": 1, "ttl": 4})
        self.assertEqual(result["packet_status"], "DUP")

    def test_unseen_recent_out_of_order_and_relay_are_not_duplicates(self):
        aggregator = PacketAggregator()
        aggregator.ingest({"src": 1, "dst": 3, "seq": 10, "ttl": 4})
        self.assertEqual(aggregator.ingest({"src": 1, "dst": 3, "seq": 9, "ttl": 4})["packet_status"], "OK")
        self.assertEqual(aggregator.ingest({"src": 1, "dst": 3, "seq": 10, "ttl": 3})["packet_status"], "OK")
        self.assertEqual(aggregator.ingest({"src": 1, "dst": 3, "seq": 10, "ttl": 3})["packet_status"], "DUP")

    def test_duplicate_flood_does_not_evict_recent_frame(self):
        aggregator = PacketAggregator()
        packet = {"src": 1, "dst": 3, "seq": 10, "ttl": 4}
        aggregator.ingest(packet)
        for _ in range(100):
            self.assertEqual(aggregator.ingest(packet)["packet_status"], "DUP")
