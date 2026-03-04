import tempfile
import unittest
from pathlib import Path

from arp_spoof_detector import ARP, ArpSpoofDetector, DetectorConfig


class FakeArpPacket:
    def __init__(self, op=2, psrc="192.168.1.10", pdst="192.168.1.20", hwsrc="aa:bb:cc:dd:ee:ff"):
        self.op = op
        self.psrc = psrc
        self.pdst = pdst
        self.hwsrc = hwsrc

    def haslayer(self, layer):
        return layer is ARP


class FakeNonArpPacket:
    op = 2

    @staticmethod
    def haslayer(layer):
        return False


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = str(Path(self.tmpdir.name) / "alerts.log")
        self.alerts = []
        self.detector = ArpSpoofDetector(
            config=DetectorConfig(
                gateway_ip="192.168.1.1",
                gratuitous_threshold=2,
                alert_log_path=self.log_path,
            ),
            alert_callback=self.alerts.append,
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_learns_host_without_alert(self):
        pkt = FakeArpPacket(psrc="192.168.1.50", hwsrc="00:11:22:33:44:55")

        self.detector.process_arp(pkt)

        self.assertEqual(self.detector.known_hosts["192.168.1.50"], "00:11:22:33:44:55")
        self.assertEqual(self.alerts, [])

    def test_detects_mac_change_and_updates_table(self):
        first = FakeArpPacket(psrc="192.168.1.50", hwsrc="00:11:22:33:44:55")
        second = FakeArpPacket(psrc="192.168.1.50", hwsrc="66:77:88:99:aa:bb")

        self.detector.process_arp(first)
        self.detector.process_arp(second)

        self.assertEqual(len(self.alerts), 1)
        self.assertIn("ARP SPOOF DETECTED", self.alerts[0])
        self.assertEqual(self.detector.known_hosts["192.168.1.50"], "66:77:88:99:aa:bb")

    def test_detects_gateway_mac_change_as_critical(self):
        first = FakeArpPacket(psrc="192.168.1.1", hwsrc="00:11:22:33:44:55")
        second = FakeArpPacket(psrc="192.168.1.1", hwsrc="66:77:88:99:aa:bb")

        self.detector.process_arp(first)
        self.detector.process_arp(second)

        self.assertEqual(len(self.alerts), 2)
        self.assertIn("CRITICAL! Gateway MAC has changed", self.alerts[1])

    def test_detects_gratuitous_arp_at_threshold(self):
        pkt = FakeArpPacket(psrc="192.168.1.50", pdst="192.168.1.50")

        self.detector.process_arp(pkt)
        self.detector.process_arp(pkt)

        self.assertEqual(self.detector.gratuitous_counter["192.168.1.50"], 2)
        self.assertTrue(any("Gratuitous ARP storm detected" in alert for alert in self.alerts))

    def test_ignores_non_arp_packet(self):
        self.detector.process_arp(FakeNonArpPacket())
        self.assertEqual(self.alerts, [])

    def test_ignores_non_reply_arp_packets(self):
        pkt = FakeArpPacket(op=1)
        self.detector.process_arp(pkt)

        self.assertEqual(self.detector.known_hosts, {})
        self.assertEqual(self.detector.gratuitous_counter, {})


if __name__ == "__main__":
    unittest.main()
