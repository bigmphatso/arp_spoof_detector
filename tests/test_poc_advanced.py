import tempfile
import unittest
from pathlib import Path
from threading import Event

from arp_spoof_detector import ARP, ArpSpoofDetector, DetectorConfig


class FakeArpPacket:
    def __init__(self, op=2, psrc="192.168.1.10", pdst="192.168.1.20", hwsrc="aa:bb:cc:dd:ee:ff"):
        self.op = op
        self.psrc = psrc
        self.pdst = pdst
        self.hwsrc = hwsrc

    def haslayer(self, layer):
        return layer is ARP


class TestAdvancedProofOfConcept(unittest.TestCase):
    def test_advanced_multi_event_proof_of_concept(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = str(Path(tmpdir) / "advanced_poc_alerts.log")
            alerts = []
            detector = ArpSpoofDetector(
                config=DetectorConfig(
                    gateway_ip="192.168.1.1",
                    gratuitous_threshold=2,
                    alert_log_path=log_file,
                    counter_reset_seconds=1,
                ),
                alert_callback=alerts.append,
            )

            detector.process_arp(FakeArpPacket(psrc="192.168.1.1", hwsrc="00:11:22:33:44:55"))
            detector.process_arp(FakeArpPacket(psrc="192.168.1.1", hwsrc="66:77:88:99:aa:bb"))

            detector.process_arp(FakeArpPacket(psrc="192.168.1.50", pdst="192.168.1.50"))
            detector.process_arp(FakeArpPacket(psrc="192.168.1.50", pdst="192.168.1.50"))

            self.assertGreaterEqual(len(alerts), 3)
            self.assertTrue(any("ARP SPOOF DETECTED" in msg for msg in alerts))
            self.assertTrue(any("CRITICAL! Gateway MAC has changed" in msg for msg in alerts))
            self.assertTrue(any("Gratuitous ARP storm detected" in msg for msg in alerts))

            stop_event = Event()

            def one_cycle_sleep(_seconds):
                stop_event.set()

            detector.reset_gratuitous_counters(stop_event=stop_event, sleep_fn=one_cycle_sleep)
            self.assertEqual(detector.gratuitous_counter, {})

            content = Path(log_file).read_text(encoding="utf-8")
            self.assertIn("CRITICAL! Gateway MAC has changed", content)
            self.assertIn("Gratuitous ARP storm detected", content)


if __name__ == "__main__":
    unittest.main()
