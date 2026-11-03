"""Apartado 1, d): hipotesis del retardo y huella de la pila TCP.

- N = 2: percentiles 10, 50 y 90 de duration por clase y, en BENIGN, por
  destino (192.168.10.0/24 frente a externo, y 192.168.10.50:80).
- p0f sobre los SYN de los dos pcaps: sistema operativo detectado frente al
  tamano del SYN (52 bytes frente a otros) y frente a la clase. El tamano sale
  del raw_sig de cada registro de p0f (longitud de las opciones TCP e IP).

Uso desde la raiz del repo: python -m src.apartado1.retardo_huella"""
import bisect
import calendar
import ipaddress
import os
import subprocess
import time

import numpy as np
import pandas as pd

from src.ml.config_barrido import PCAPS
from src.validation.validate_truncator import repo_en_wsl

DIR = "results/apartado1"
DIR_DATOS = "data/apartado1"
RED_INTERNA = ipaddress.ip_network("192.168.10.0/24")
FILTRO_SYN = "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0"
LONGITUD_OPCION = {"mss": 4, "ws": 3, "sok": 2, "ts": 10, "sack": 2, "nop": 1}


def tamano_syn(raw_sig):
    """Bytes IP del SYN segun el raw_sig de p0f (ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass)."""
    partes = raw_sig.split(":")
    longitud = 40 + int(partes[2])  # cabeceras IP y TCP minimas + opciones IP
    for opcion in filter(None, partes[5].split(",")):
        if opcion.startswith("eol+"):
            longitud += 1 + int(opcion[4:])
        else:
            longitud += LONGITUD_OPCION.get(opcion, 0)
    return longitud


def leer_p0f(ruta):
    """Registros mod=syn de un log de p0f: (epoch, cli, puerto, srv, puerto, os, raw_sig)."""
    registros = []
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for linea in f:
            if "mod=syn|" not in linea or "subj=cli" not in linea:
                continue
            fecha, resto = linea[1:].split("] ", 1)
            campos = dict(c.split("=", 1) for c in resto.strip().split("|"))
            cli, pc = campos["cli"].rsplit("/", 1)
            srv, ps = campos["srv"].rsplit("/", 1)
            epoch = calendar.timegm(time.strptime(fecha, "%Y/%m/%d %H:%M:%S"))
            registros.append((epoch, cli, int(pc), srv, int(ps), campos["os"], campos["raw_sig"]))
    return registros


def por_conexion(registros, clave):
    """Primer registro de p0f de cada conexion de L: la mas reciente de su
    5-tupla con ts <= hora del registro + 1 s (p0f da la hora en segundos)."""
    conexiones = {}
    for fila, h1, p1, h2, p2, ts in zip(clave["fila"], clave["id.orig_h"], clave["id.orig_p"],
                                        clave["id.resp_h"], clave["id.resp_p"], clave["ts_ref"].astype(float)):
        conexiones.setdefault((h1, int(p1), h2, int(p2)), []).append((ts, fila))
    for lista in conexiones.values():
        lista.sort()
    asignados, sin_conexion = {}, 0
    for epoch, cli, pc, srv, ps, os_, raw in registros:
        lista = conexiones.get((cli, pc, srv, ps))
        j = bisect.bisect_right([t for t, _ in lista], epoch + 1) - 1 if lista else -1
        if j < 0:
            sin_conexion += 1
            continue
        asignados.setdefault(lista[j][1], (os_, tamano_syn(raw)))
    return asignados, sin_conexion


def duration_n2():
    k = pd.read_csv("data/weka/ddos_n2_clave.csv")
    interna = k["id.resp_h"].map(lambda h: ipaddress.ip_address(h) in RED_INTERNA)
    web = (k["id.resp_h"] == "192.168.10.50") & (k["id.resp_p"] == 80)
    benigna = k["label"] == "BENIGN"
    grupos = {
        "DDoS": k["label"] == "DDoS",
        "BENIGN (todas)": benigna,
        "BENIGN destino 192.168.10.0/24": benigna & interna,
        "BENIGN destino externo": benigna & ~interna,
        "BENIGN destino 192.168.10.50:80": benigna & web,
    }
    filas = []
    for grupo, m in grupos.items():
        d = k.loc[m, "duration"].astype(float)
        filas.append({"grupo": grupo, "conexiones": int(m.sum()),
                      **{f"p{p}_s": float(np.percentile(d, p)) for p in (10, 50, 90)}})
    return pd.DataFrame(filas)


def ejecutar_p0f(pcap):
    os.makedirs(DIR_DATOS, exist_ok=True)
    repo, destino = repo_en_wsl(), f"{DIR_DATOS}/p0f_{pcap}.log"
    comando = (f"rm -f /tmp/p0f_{pcap}.log; TZ=UTC p0f -f /etc/p0f/p0f.fp -r {repo}/data/pcaps/{pcap}.pcap "
               f"-o /tmp/p0f_{pcap}.log '{FILTRO_SYN}' > /dev/null 2>&1; cp /tmp/p0f_{pcap}.log {repo}/{destino}\n")
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=comando.encode(), check=True)
    return destino


if __name__ == "__main__":
    inicio = time.perf_counter()
    os.makedirs(DIR, exist_ok=True)
    dur = duration_n2()
    dur.to_csv(f"{DIR}/d_n2_duration_por_grupo.csv", index=False, lineterminator="\n")

    clave = pd.read_csv("data/weka/ddos_full_clave.csv", dtype={"ts_ref": str})
    filas, total_registros, total_sin = [], 0, 0
    tiempos = {}
    for pcap in PCAPS:
        t0 = time.perf_counter()
        registros = leer_p0f(ejecutar_p0f(pcap))
        tiempos[pcap] = round(time.perf_counter() - t0, 1)
        k = clave[clave["origen"] == pcap]
        asignados, sin = por_conexion(registros, k)
        total_registros += len(registros)
        total_sin += sin
        etiquetas = dict(zip(k["fila"], k["label"]))
        filas += [{"pcap": pcap, "clase": etiquetas[fila], "os": o, "tam_syn": t} for fila, (o, t) in asignados.items()]
    p = pd.DataFrame(filas)
    p["syn"] = np.where(p["tam_syn"] == 52, "52 bytes", "otros")
    p["familia_os"] = p["os"].str.replace(r"\s.*$", "", regex=True)

    os_tam = pd.crosstab(p["os"], p["syn"], margins=True)
    os_clase = pd.crosstab(p["os"], p["clase"], margins=True)
    tam_clase = pd.crosstab(p["syn"], p["clase"], margins=True)
    os_tam.to_csv(f"{DIR}/d_p0f_os_frente_a_tam_syn.csv", lineterminator="\n")
    os_clase.to_csv(f"{DIR}/d_p0f_os_frente_a_clase.csv", lineterminator="\n")
    tam_clase.to_csv(f"{DIR}/d_p0f_tam_syn_frente_a_clase.csv", lineterminator="\n")
    tam_exacto = pd.crosstab(p["tam_syn"], p["clase"])
    tam_exacto.to_csv(f"{DIR}/d_p0f_tam_syn_exacto_frente_a_clase.csv", lineterminator="\n")

    lineas = ["d) HIPOTESIS DEL RETARDO Y HUELLA", "",
              "--- N = 2: duration (segundos) por grupo", dur.to_string(index=False, float_format=lambda x: f"{x:.6f}"), "",
              f"--- p0f 3.09b sobre los SYN de los dos pcaps ({total_registros} registros; {total_sin} no corresponden a conexiones de L)",
              f"    Conexiones de L con registro de p0f: {len(p)} de {len(clave)}; por clase: {p['clase'].value_counts().to_dict()}", "",
              "Sistema operativo detectado frente al tamano del SYN (conexiones):", os_tam.to_string(), "",
              "Sistema operativo detectado frente a la clase (conexiones):", os_clase.to_string(), "",
              "Tamano del SYN frente a la clase (conexiones):", tam_clase.to_string(), "",
              f"Tiempo: p0f {tiempos}; total {round(time.perf_counter() - inicio, 1)} s"]
    open(f"{DIR}/resumen_d.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lineas) + "\n")
    print("\n".join(lineas))
