import unittest
from scapy.layers.l2 import ARP, Ether
from network.live_arp_formatter import PACKET_EVENT_FIELDS, process_arp_packet


class TestLiveArpFormatter(unittest.TestCase):
    def test_arp_reply_normalized_fields(self):
        packet = ARP(
            op=2,
            hwsrc="8C:88:2B:40:07:BE",
            psrc="192.168.0.3",
            hwdst="E4:5F:01:96:47:65",
            pdst="192.168.0.101",
        )
        packet.sniffed_on = "Wi-Fi"

        result = process_arp_packet(packet)

        self.assertIsNotNone(result)
        self.assertEqual(set(result.keys()), set(PACKET_EVENT_FIELDS))
        self.assertEqual(result["operation"], "reply")
        self.assertEqual(result["sender_mac"], "8c:88:2b:40:07:be")
        self.assertEqual(result["target_mac"], "e4:5f:01:96:47:65")
        self.assertEqual(result["sender_ip"], "192.168.0.3")
        self.assertEqual(result["target_ip"], "192.168.0.101")
        self.assertEqual(result["interface"], "Wi-Fi")
        self.assertGreater(result["packet_size"], 0)

    def test_arp_request_default_interface(self):
        packet = ARP(
            op=1,
            hwsrc="AA:BB:CC:DD:EE:FF",
            psrc="192.168.1.10",
            hwdst="00:00:00:00:00:00",
            pdst="192.168.1.1",
        )

        result = process_arp_packet(packet, default_interface="eth0")

        self.assertEqual(result["operation"], "request")
        self.assertEqual(result["sender_mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(result["interface"], "eth0")

    def test_unknown_arp_opcode(self):
        packet = ARP(op=99, psrc="192.168.1.20", pdst="192.168.1.1")
        result = process_arp_packet(packet)
        self.assertEqual(result["operation"], "unknown")

    def test_non_arp_and_none_return_none(self):
        self.assertIsNone(process_arp_packet(None))
        self.assertIsNone(process_arp_packet(Ether()))


if __name__ == "__main__":
    unittest.main()