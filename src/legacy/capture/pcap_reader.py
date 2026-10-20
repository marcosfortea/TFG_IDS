from scapy.all import PcapReader

from src.legacy.flow.flow_manager import FlowManager
from src.legacy.capture.capturer import (
    process_packet,
    PROCESSED,
    DISCARD_NO_IP,
    DISCARD_NO_TRANSPORT,
    DISCARD_MALFORMED,
)
from src.legacy.features.csv_exporter import export_flows_to_csv


def read_pcap_and_export(pcap_path, output_path, timeout_seconds=None, sweep_interval=None):
    """Lee un pcap paquete a paquete (sin cargarlo entero en memoria), exporta
    sus flujos a CSV y devuelve (flujos, contadores de paquetes)."""
    manager_kwargs = {}
    if timeout_seconds is not None:
        manager_kwargs["timeout_seconds"] = timeout_seconds
    if sweep_interval is not None:
        manager_kwargs["sweep_interval"] = sweep_interval
    manager = FlowManager(**manager_kwargs)

    counters = {
        "leidos": 0,
        "procesados": 0,
        "descartados_no_ip": 0,
        "descartados_no_tcp_udp": 0,
        "descartados_malformado": 0,
    }

    with PcapReader(pcap_path) as pcap:
        for packet in pcap:
            counters["leidos"] += 1
            resultado = process_packet(packet, manager=manager)

            if resultado == PROCESSED:
                counters["procesados"] += 1
            elif resultado == DISCARD_NO_IP:
                counters["descartados_no_ip"] += 1
            elif resultado == DISCARD_NO_TRANSPORT:
                counters["descartados_no_tcp_udp"] += 1
            elif resultado == DISCARD_MALFORMED:
                counters["descartados_malformado"] += 1

    flows = manager.close_all_flows()
    export_flows_to_csv(flows, output_path)

    descartados_total = counters["leidos"] - counters["procesados"]
    print(f"Paquetes leidos: {counters['leidos']}")
    print(f"Paquetes procesados: {counters['procesados']}")
    print(f"Paquetes descartados: {descartados_total}")
    print(f"  sin IP: {counters['descartados_no_ip']}")
    print(f"  sin TCP/UDP: {counters['descartados_no_tcp_udp']}")
    print(f"  malformados: {counters['descartados_malformado']}")

    return flows, counters


if __name__ == "__main__":
    import sys

    flows, counters = read_pcap_and_export(sys.argv[1], sys.argv[2])
    print(f"{len(flows)} flujo(s) exportado(s) a {sys.argv[2]}")
