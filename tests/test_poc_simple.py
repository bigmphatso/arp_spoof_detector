import tempfile
import unittest
from pathlib import Path

from arp_spoof_detector import ARP, ArpSpoofDetector, DetectorConfig


class FakeArpPacket:
    def __init__(self, op=2, psrc="192.168.1.50", pdst="192.168.1.10", hwsrc="00:11:22:33:44:55"):
        self.op = op
        self.psrc = psrc
        self.pdst = pdst
        self.hwsrc = hwsrc

    def haslayer(self, layer):
        return layer is ARP


class TestSimpleProofOfConcept(unittest.TestCase):
    def test_simple_spoof_detection_proof_of_concept(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = str(Path(tmpdir) / "simple_poc_alerts.log")
            alerts = []
            detector = ArpSpoofDetector(
                config=DetectorConfig(alert_log_path=log_file),
                alert_callback=alerts.append,
            )

            detector.process_arp(FakeArpPacket(hwsrc="00:11:22:33:44:55"))
            detector.process_arp(FakeArpPacket(hwsrc="66:77:88:99:aa:bb"))

            self.assertEqual(len(alerts), 1)
            self.assertIn("ARP SPOOF DETECTED", alerts[0])
            self.assertIn("192.168.1.50", alerts[0])

            content = Path(log_file).read_text(encoding="utf-8")
            self.assertIn("ARP SPOOF DETECTED", content)


if __name__ == "__main__":
    unittest.main()
