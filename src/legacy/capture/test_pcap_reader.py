import os
import tempfile

import pandas as pd
from scapy.all import IP, TCP, UDP, ARP, Ether, wrpcap

from src.legacy.capture.pcap_reader import read_pcap_and_export
from src.legacy.flow.flow_manager import DEFAULT_TIMEOUT_SECONDS


def _pkt(layer, timestamp):
    packet = Ether() / layer
    packet.time = timestamp
    return packet


def _tcp(src_ip, dst_ip, sport, dport, timestamp):
    return _pkt(IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport), timestamp)


def _export_and_load(packets, **kwargs):
    fd_pcap, pcap_path = tempfile.mkstemp(suffix=".pcap")
    os.close(fd_pcap)
    fd_csv, csv_path = tempfile.mkstemp(suffix=".csv")
    os.close(fd_csv)
    try:
        wrpcap(pcap_path, packets)
        flows, counters = read_pcap_and_export(pcap_path, csv_path, **kwargs)
        df = pd.read_csv(csv_path)
        return flows, df, counters
    finally:
        os.remove(pcap_path)
        os.remove(csv_path)


# Caso base: 3 flujos conocidos (regresión del test anterior)
packets = [
    IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80),
    IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80),
    IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1111),
    IP(src="10.0.0.3", dst="8.8.8.8") / UDP(sport=2222, dport=53),
    IP(src="10.0.0.4", dst="10.0.0.5") / TCP(sport=3333, dport=443),
    IP(src="10.0.0.5", dst="10.0.0.4") / TCP(sport=443, dport=3333),
]
flows, df, counters = _export_and_load(packets)
assert len(df) == 3, f"Se esperaban 3 flujos, se obtuvieron {len(df)}"
assert len(flows) == 3
row_a = df[df["src_port"] == 1111].iloc[0]
assert row_a["spkts"] == 2 and row_a["dpkts"] == 1
row_b = df[df["src_port"] == 2222].iloc[0]
assert row_b["spkts"] == 1 and row_b["dpkts"] == 0
row_c = df[df["src_port"] == 3333].iloc[0]
assert row_c["spkts"] == 1 and row_c["dpkts"] == 1
print("OK: caso base (3 flujos conocidos)")


# 1) Flujo unidireccional: solo origen -> destino, sin respuesta -> dpkts=0
packets = [
    _tcp("10.0.1.1", "10.0.1.2", 1000, 80, 1000.0),
    _tcp("10.0.1.1", "10.0.1.2", 1000, 80, 1000.1),
]
flows, df, counters = _export_and_load(packets)
assert len(df) == 1
assert df.loc[0, "spkts"] == 2
assert df.loc[0, "dpkts"] == 0
# La dirección de vuelta no ha visto ningún paquete: dttl/dload deben
# valer 0, no fallar ni dar NaN/inf.
assert df.loc[0, "dttl"] == 0
assert df.loc[0, "dload"] == 0
print("OK: caso 1 (flujo unidireccional) - dpkts=0, dttl=0, dload=0")


# 2) Flujo de un solo paquete -> una fila, dur=0, sload/dload=0 (nunca inf/NaN)
packets = [
    _tcp("10.0.2.1", "10.0.2.2", 2000, 443, 2000.0),
]
flows, df, counters = _export_and_load(packets)
assert len(df) == 1
assert df.loc[0, "dur"] == 0
assert df.loc[0, "sload"] == 0
assert df.loc[0, "dload"] == 0
print("OK: caso 2 (un solo paquete) - dur=0, sload=0, dload=0")


# 3) Un paquete ARP mezclado -> descartado (sin IP), no rompe nada
packets = [
    _tcp("10.0.3.1", "10.0.3.2", 3000, 22, 3000.0),
    _pkt(ARP(psrc="10.0.3.1", pdst="10.0.3.2"), 3000.05),
    _tcp("10.0.3.2", "10.0.3.1", 22, 3000, 3000.1),
]
flows, df, counters = _export_and_load(packets)
assert len(df) == 1
assert counters["leidos"] == 3
assert counters["procesados"] == 2
assert counters["descartados_no_ip"] == 1
print("OK: caso 3 (ARP mezclado) - descartado sin romper nada")


# 4) Misma 5-tupla con un hueco de más de T segundos -> dos flujos, no uno.
# sweep_interval=1 fuerza el barrido en cada paquete: con solo 3 paquetes en
# este pcap sintético, el barrido por defecto (cada 1000 paquetes) no
# llegaría a dispararse nunca dentro del test.
gap = DEFAULT_TIMEOUT_SECONDS + 80
packets = [
    _tcp("10.0.4.1", "10.0.4.2", 4000, 8080, 5000.0),
    _tcp("10.0.4.1", "10.0.4.2", 4000, 8080, 5000.5),
    _tcp("10.0.4.1", "10.0.4.2", 4000, 8080, 5000.5 + gap),
]
flows, df, counters = _export_and_load(packets, sweep_interval=1)
assert len(df) == 2, f"Se esperaban 2 flujos separados por timeout, se obtuvieron {len(df)}"
rows = df[df["src_port"] == 4000]
assert len(rows) == 2
assert sorted(rows["spkts"].tolist()) == [1, 2]
print("OK: caso 4 (hueco > timeout) - dos flujos separados, no uno")


# 5) sload/dload con bytes y duración calculados a mano.
# TCP/IP sin payload y sin opciones = 20 (cabecera IP) + 20 (cabecera TCP)
# = 40 bytes por paquete a nivel IP (verificado con PcapReader, no con
# len(paquete) que incluiría además los 14 bytes de Ethernet).
# 2 paquetes forward (t=6000.0, t=6002.0) + 1 backward (t=6001.0):
#   dur = 6002.0 - 6000.0 = 2.0 s
#   sbytes = 2 * 40 = 80  -> sload = 80 * 8 / 2.0 = 320.0 bit/s
#   dbytes = 1 * 40 = 40  -> dload = 40 * 8 / 2.0 = 160.0 bit/s
packets = [
    _tcp("10.0.5.1", "10.0.5.2", 5000, 80, 6000.0),
    _tcp("10.0.5.2", "10.0.5.1", 80, 5000, 6001.0),
    _tcp("10.0.5.1", "10.0.5.2", 5000, 80, 6002.0),
]
flows, df, counters = _export_and_load(packets)
assert len(df) == 1
row = df.iloc[0]
assert row["proto"] == "tcp"
assert row["sttl"] == 64 and row["dttl"] == 64  # TTL por defecto de Scapy
assert row["sbytes"] == 80 and row["dbytes"] == 40
assert row["dur"] == 2.0
assert row["sload"] == 320.0, f"sload esperado 320.0, obtenido {row['sload']}"
assert row["dload"] == 160.0, f"dload esperado 160.0, obtenido {row['dload']}"
print("OK: caso 5 (sload/dload calculados a mano) - 320.0 / 160.0 bit/s")
