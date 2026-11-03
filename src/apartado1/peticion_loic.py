"""Apartado 1, a) y b): verificacion de la peticion de LOIC y del benigno equiparable.

a) Con tshark sobre el pcap completo: carga util del primer paquete con datos
   de 172.16.0.1 a 192.168.10.50:80 en cada conexion etiquetada DDoS (cargas
   distintas con recuento y %, en hexadecimal y ASCII; % con exactamente 20
   bytes). Metodo, URI, version y user_agent del http.log de Zeek de la misma
   ejecucion que el conn.log de referencia. Es una verificacion, no un
   atributo del modelo.
b) Conexiones BENIGN de 172.16.0.1 a 192.168.10.50:80 en los dos pcaps.

Uso desde la raiz del repo: python -m src.apartado1.peticion_loic [a] [b]"""
import bisect
import os
import subprocess
import sys
import time

import pandas as pd

from src.labeling.label_conn import IP_ATACANTE, IP_VICTIMA, PUERTO_VICTIMA, read_conn_log
from src.ml.config_barrido import PCAPS
from src.validation.validate_truncator import repo_en_wsl

DIR = "results/apartado1"
DIR_DATOS = "data/apartado1"
HTTP_LOG = "data/zeek/ddos_ventana_http.log"
TOLERANCIA_US = 1  # como el truncador


def _ascii(hexa):
    """Carga util en ASCII, con los no imprimibles escapados (\\r, \\n, \\xNN)."""
    salida = []
    for b in bytes.fromhex(hexa):
        if b == 13:
            salida.append("\\r")
        elif b == 10:
            salida.append("\\n")
        else:
            salida.append(chr(b) if 32 <= b < 127 else f"\\x{b:02x}")
    return "".join(salida)


def extraer_con_tshark(destino):
    """Paquetes con datos de 172.16.0.1 a 192.168.10.50:80 del pcap completo."""
    os.makedirs(os.path.dirname(destino), exist_ok=True)
    repo = repo_en_wsl()
    filtro = f"ip.src=={IP_ATACANTE} && ip.dst=={IP_VICTIMA} && tcp.dstport=={PUERTO_VICTIMA} && tcp.len>0"
    comando = (
        f"tshark -r {repo}/data/pcaps/ddos_ventana.pcap -o tcp.desegment_tcp_streams:FALSE -Y '{filtro}' "
        f"-T fields -E separator=, -e frame.time_epoch -e tcp.srcport -e tcp.len -e tcp.payload "
        f"> {repo}/{destino} 2>/dev/null\n"
    )
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=comando.encode(), check=True)
    return comando.strip()


def primer_paquete_por_conexion(paquetes, conexiones):
    """Primer paquete con datos de cada conexion, asignado con la regla del
    truncador: la conexion mas reciente del puerto con ts <= T (mayor
    timestamp visto en la 5-tupla). Devuelve {uid: (longitud, carga)}."""
    por_puerto = {}
    for puerto, g in conexiones.groupby("id.orig_p"):
        g = g.sort_values("ts_us")
        por_puerto[int(puerto)] = (g["ts_us"].tolist(), g["uid"].tolist())
    mayor, primero = {}, {}
    for ts_us, puerto, longitud, carga in paquetes:
        if puerto not in por_puerto:
            continue
        mayor[puerto] = max(mayor.get(puerto, 0), ts_us)
        inicios, uids = por_puerto[puerto]
        j = bisect.bisect_right(inicios, mayor[puerto] + TOLERANCIA_US) - 1
        if j >= 0:
            primero.setdefault(uids[j], (longitud, carga))
    return primero


def _leer_paquetes(ruta):
    with open(ruta, encoding="utf-8") as f:
        for linea in f:
            t, puerto, longitud, carga = linea.strip().split(",")
            yield round(float(t) * 1_000_000), int(puerto), int(longitud), carga


def parte_a():
    inicio = time.perf_counter()
    salida_tshark = f"{DIR_DATOS}/tshark_loic.csv"
    comando = extraer_con_tshark(salida_tshark)
    t_tshark = round(time.perf_counter() - inicio, 1)

    ref = pd.read_csv("data/labeled/ddos_ventana_labeled.csv", low_memory=False)
    patron = ref[(ref["id.orig_h"] == IP_ATACANTE) & (ref["id.resp_h"] == IP_VICTIMA)
                 & (ref["id.resp_p"] == PUERTO_VICTIMA) & (ref["proto"] == "tcp")].copy()
    patron["ts_us"] = (patron["ts"] * 1_000_000).round().astype("int64")
    primero = primer_paquete_por_conexion(_leer_paquetes(salida_tshark), patron)

    ddos = patron[patron["label"] == "DDoS"]
    cargas = pd.DataFrame([{"uid": u, "longitud": primero[u][0], "carga_hex": primero[u][1]}
                           for u in ddos["uid"] if u in primero])
    sin_datos = len(ddos) - len(cargas)
    tabla = cargas.groupby(["carga_hex", "longitud"]).size().rename("recuento").reset_index()
    tabla["porcentaje"] = 100 * tabla["recuento"] / len(cargas)
    tabla["carga_ascii"] = tabla["carga_hex"].map(_ascii)
    tabla = tabla.sort_values("recuento", ascending=False)
    os.makedirs(DIR, exist_ok=True)
    tabla.to_csv(f"{DIR}/a_cargas_loic.csv", index=False, lineterminator="\n")

    # http.log de la misma ejecucion que el conn.log de referencia
    if not os.path.exists(HTTP_LOG):
        subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"],
                       input=f"cp ~/zeek_ddos_C/http.log {repo_en_wsl()}/{HTTP_LOG}\n".encode(), check=True)
    http = read_conn_log(HTTP_LOG)
    h = http[http["uid"].isin(ddos["uid"])]
    campos = ["method", "host", "uri", "version", "user_agent"]
    http_tabla = h[campos].fillna("-").astype(str).groupby(campos).size().rename("transacciones").reset_index()
    http_tabla["porcentaje"] = 100 * http_tabla["transacciones"] / len(h)
    http_tabla = http_tabla.sort_values("transacciones", ascending=False)
    http_tabla.to_csv(f"{DIR}/a_http_loic.csv", index=False, lineterminator="\n")

    exactos = int((cargas["longitud"] == 20).sum())
    lineas = [
        "a) PETICION DE LOIC (conexiones etiquetadas DDoS, pcap completo ddos_ventana)",
        f"   Comando: {comando}",
        f"   Conexiones DDoS: {len(ddos)}; con paquete de datos de cliente: {len(cargas)}; sin el: {sin_datos}",
        f"   Primer paquete con datos de exactamente 20 bytes: {exactos} ({100 * exactos / len(cargas):.4f} %)",
        f"   Cargas distintas en el primer paquete con datos: {len(tabla)}",
        "   recuento |       % | bytes | ASCII | hexadecimal",
    ]
    for _, f in tabla.head(15).iterrows():
        lineas.append(f"   {f['recuento']:8d} | {f['porcentaje']:7.4f} | {f['longitud']:5d} | {f['carga_ascii']} | {f['carga_hex']}")
    lineas += [
        f"   http.log de Zeek: {len(h)} transacciones en {h['uid'].nunique()} conexiones DDoS",
        "   transacciones |       % | metodo | host | uri | version | user_agent",
    ]
    for _, f in http_tabla.head(15).iterrows():
        lineas.append(f"   {f['transacciones']:13d} | {f['porcentaje']:7.4f} | {f['method']} | {f['host']} | {f['uri']} | {f['version']} | {f['user_agent']}")
    return lineas, t_tshark


def parte_b():
    partes = []
    for pcap in PCAPS:
        r = pd.read_csv(f"data/labeled/{pcap}_labeled.csv", low_memory=False)
        m = r[(r["label"] == "BENIGN") & (r["id.orig_h"] == IP_ATACANTE) & (r["id.resp_h"] == IP_VICTIMA)
              & (r["id.resp_p"] == PUERTO_VICTIMA) & (r["proto"] == "tcp")]
        partes.append(m.assign(pcap=pcap))
    d = pd.concat(partes, ignore_index=True).sort_values("ts")
    d["ts"] = d["ts"].map(lambda t: f"{t:.6f}")
    columnas = ["pcap", "ts", "uid", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state", "service"]
    d[columnas].to_csv(f"{DIR}/b_benigno_equiparable.csv", index=False, lineterminator="\n")
    dist = d["orig_bytes"].fillna(-1).value_counts().sort_index()
    exactas = int((d["orig_bytes"] == 20).sum())

    lineas = [
        "b) BENIGNO EQUIPARABLE (BENIGN, 172.16.0.1 -> 192.168.10.50:80, TCP, dos pcaps)",
        f"   Conexiones: {len(d)} " + str(d["pcap"].value_counts().to_dict()),
        f"   Con orig_bytes exactamente 20: {exactas}",
        "   Distribucion de orig_bytes: " + ", ".join(f"{int(k)}: {v}" for k, v in dist.items()),
        "   pcap | ts | orig_bytes | resp_bytes | conn_state",
    ]
    for _, f in d.iterrows():
        lineas.append(f"   {f['pcap']} | {f['ts']} | {f['orig_bytes']:.0f} | {f['resp_bytes']:.0f} | {f['conn_state']}")
    return lineas


if __name__ == "__main__":
    partes = sys.argv[1:] or ["a", "b"]
    os.makedirs(DIR, exist_ok=True)
    if "a" in partes:
        inicio = time.perf_counter()
        lineas, t_tshark = parte_a()
        total = round(time.perf_counter() - inicio, 1)
        lineas.append(f"   Tiempo: tshark {t_tshark} s; total {total} s")
        open(f"{DIR}/resumen_a.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lineas) + "\n")
        print("\n".join(lineas))
    if "b" in partes:
        inicio = time.perf_counter()
        lineas = parte_b()
        lineas.append(f"   Tiempo: {round(time.perf_counter() - inicio, 1)} s")
        open(f"{DIR}/resumen_b.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lineas) + "\n")
        print("\n".join(lineas))
