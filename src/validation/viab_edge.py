"""Viabilidad 2a (DESECHABLE, no se analiza como resultado): resume la captura de Edge headless.

Con el pcap del router (tcpdump en eth4) y la IP de la Windows que lanzo Edge:
- conexiones TCP nuevas del cliente (con SYN del cliente) y extrapolacion a 12 min;
- orig_bytes (min / mediana / max) del conn.log del pcap COMPLETO y del truncado a N = 4 (como se midio LOIC);
- URIs pedidas (http.log) para ver si Edge baja tambien los sub-recursos (css, js, json).

Desde la raiz: python -m src.validation.viab_edge PCAP IP_CLIENTE [--segundos 120]
Salida en prueba_fase1/viab_edge/ y data/ (sin git)."""
import argparse
import collections
import os
import subprocess

import pandas as pd

from src.capture.pcap_truncator import truncate_pcap
from src.labeling.label_conn import read_conn_log
from src.validation.validate_truncator import repo_en_wsl, unir_conn_logs, zeek_por_ficheros

N = 4


def zeek(pcap, destino):
    os.makedirs(destino, exist_ok=True)
    r = repo_en_wsl()
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], check=True,
                   input=f"cd {r}/{destino} && rm -f *.log && /opt/zeek/bin/zeek -C -r {r}/{pcap}\n".encode())


def estadistica(df, etiqueta):
    s = pd.to_numeric(df["orig_bytes"], errors="coerce").fillna(0)
    print(f"  {etiqueta}: {len(s)} conexiones | orig_bytes min {s.min():g} / mediana {s.median():g} / max {s.max():g} | "
          f"con orig_bytes = 0: {int((s == 0).sum())} ({100 * (s == 0).mean():.1f} %)")
    print(f"    valores mas frecuentes: {s.value_counts().head(8).to_dict()}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("ip_cliente")
    ap.add_argument("--segundos", type=float, default=120)
    a = ap.parse_args()
    nombre = os.path.splitext(os.path.basename(a.pcap))[0]
    pcap = a.pcap.replace("\\", "/")

    completo = f"prueba_fase1/viab_edge/zeek_{nombre}"
    zeek(pcap, completo)
    conn = read_conn_log(f"{completo}/conn.log")
    cli = conn[(conn["proto"] == "tcp") & (conn["id.orig_h"] == a.ip_cliente)]
    con_syn = cli[cli["history"].astype(str).str.startswith("S")]
    print(f"{nombre}: conexiones TCP del cliente {a.ip_cliente}: {len(cli)}; con SYN del cliente: {len(con_syn)}")
    print(f"  extrapolacion a 12 min (x{720 / a.segundos:g}): {len(con_syn) * 720 / a.segundos:.0f} (hacen falta ~1.000)")
    estadistica(cli, "flujo completo")

    c = truncate_pcap(pcap, f"{completo}/conn.log", f"data/truncados/viab_{nombre}", N)
    logs = zeek_por_ficheros(f"viab_{nombre}_n{N}", c["num_ficheros"])
    destino = f"prueba_fase1/viab_edge/{nombre}_n{N}_conn.log"
    unir_conn_logs(logs, destino)
    t = read_conn_log(destino)
    estadistica(t[(t["proto"] == "tcp") & (t["id.orig_h"] == a.ip_cliente)], f"truncado a N = {N}")

    ruta_http = f"{completo}/http.log"
    if os.path.exists(ruta_http):
        h = read_conn_log(ruta_http)
        h = h[h["id.orig_h"] == a.ip_cliente]
        print(f"  peticiones HTTP del cliente: {len(h)} | metodo: {h['method'].value_counts().to_dict()}")
        print(f"  URIs: {collections.Counter(h['uri']).most_common(12)}")
    else:
        print("  sin http.log")
