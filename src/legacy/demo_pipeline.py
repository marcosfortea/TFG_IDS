"""Demo sin privilegios: prueba capturer -> FlowManager -> FeatureExtractor con paquetes sintéticos."""
from scapy.all import IP, TCP, UDP

from src.legacy.capture.capturer import process_packet, print_summary


def demo():
    packets = [
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80),
        IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1234),
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80),
        IP(src="10.0.0.3", dst="8.8.8.8") / UDP(sport=5000, dport=53),
    ]
    for pkt in packets:
        process_packet(pkt)
    print_summary()


if __name__ == "__main__":
    demo()
