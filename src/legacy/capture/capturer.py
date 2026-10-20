from scapy.all import sniff, IP, TCP, UDP

from src.legacy.flow.flow_manager import FlowManager
from src.legacy.features.feature_extractor import FeatureExtractor
from src.legacy.features.csv_exporter import export_flows_to_csv

flow_manager = FlowManager()

# Motivos de descarte que devuelve process_packet
DISCARD_NO_IP = "no_ip"
DISCARD_NO_TRANSPORT = "no_tcp_udp"
DISCARD_MALFORMED = "malformado"
PROCESSED = "procesado"

def process_packet(packet, manager=None):
    if manager is None:
        manager = flow_manager

    if IP not in packet:
        return DISCARD_NO_IP

    try:
        ip_origen = packet[IP].src
        ip_destino = packet[IP].dst
        # Longitud a nivel IP (cabecera + payload), no la trama L2 completa:
        # es la convención de Argus/UNSW-NB15. len(packet[IP]) mide el
        # datagrama IP igual que packet[IP].len (el campo "Total Length" de
        # la cabecera), pero también funciona con paquetes construidos en
        # memoria que nunca se han serializado/redisecado, donde .len es None.
        longitud = len(packet[IP])
        ttl = packet[IP].ttl
        timestamp = float(packet.time)

        if TCP in packet:
            protocolo = "TCP"
            puerto_origen = packet[TCP].sport
            puerto_destino = packet[TCP].dport
        elif UDP in packet:
            protocolo = "UDP"
            puerto_origen = packet[UDP].sport
            puerto_destino = packet[UDP].dport
        else:
            return DISCARD_NO_TRANSPORT  # FlowManager solo agrupa TCP/UDP en flujos

        manager.process_packet(
            ip_origen, ip_destino, puerto_origen, puerto_destino, protocolo, longitud, timestamp, ttl
        )
        return PROCESSED
    except Exception:
        return DISCARD_MALFORMED

def print_summary():
    flows = flow_manager.flows.values()
    print(f"\n{len(flows)} flujo(s) capturado(s):")
    for flow in flows:
        features = FeatureExtractor.extract(flow)
        print("-------------------------------")
        print(f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} ({flow.protocol})")
        for name, value in features.items():
            print(f"  {name}: {value}")

def capture_and_export(duration_seconds, output_path):
    print(f"Capturando paquetes durante {duration_seconds}s...")
    sniff(prn=process_packet, store=False, timeout=duration_seconds)

    flows = flow_manager.close_all_flows()
    export_flows_to_csv(flows, output_path)
    print(f"{len(flows)} flujo(s) exportado(s) a {output_path}")
    return flows

def start_capture():
    print("Capturando paquetes... (Ctrl+C para detener)")
    try:
        sniff(prn=process_packet, store=False)
    except PermissionError:
        print("Permiso denegado: ejecuta como administrador/root para capturar paquetes.")
        return
    except KeyboardInterrupt:
        pass
    print_summary()

if __name__ == "__main__":
    start_capture()
