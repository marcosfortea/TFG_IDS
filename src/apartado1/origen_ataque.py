"""Apartado 1, f): origen del ataque. Conexiones con origen 172.16.0.1 en la
ventana del DDoS y en los 1800 s anteriores y posteriores, por tramo, proto,
destino, puerto y etiqueta.

ddos_ventana no cubre los 1800 s de margen, asi que ademas se pasa Zeek por el
pcap del viernes completo, filtrado a 172.16.0.1, a un log aparte, y se etiqueta
con las mismas reglas. Los conn.log de referencia no se tocan.

Uso desde la raiz del repo: python -m src.apartado1.origen_ataque [--zeek]
(--zeek repite Zeek aunque el log ya exista)"""
import os
import subprocess
import sys
import time

import numpy as np
import pandas as pd

from src.labeling.label_conn import (
    ETIQUETA_BENIGNA, IP_ATACANTE, IP_VICTIMA, MARGEN_CONTIGUO, VENTANA_FIN, VENTANA_INICIO, label_ddos, read_conn_log,
)
from src.ml.config_barrido import PCAPS
from src.validation.validate_truncator import repo_en_wsl

DIR = "results/apartado1"
TRAMOS = ["antes", "ventana", "despues"]
FUERA = "fuera"
COLUMNAS_GRUPO = ["tramo", "proto", "id.resp_h", "id.resp_p", "label", "motivo"]
LOG_VIERNES = "data/apartado1/friday_172_16_0_1_conn.log"


def tramo(ts):
    """Tramo de cada ts respecto a la ventana, o FUERA si queda fuera de los margenes."""
    return pd.Series(np.select(
        [(ts >= VENTANA_INICIO - MARGEN_CONTIGUO) & (ts < VENTANA_INICIO),
         (ts >= VENTANA_INICIO) & (ts <= VENTANA_FIN),
         (ts > VENTANA_FIN) & (ts <= VENTANA_FIN + MARGEN_CONTIGUO)],
        TRAMOS, default=FUERA), index=ts.index)


def demo():
    t = tramo(pd.Series([VENTANA_INICIO - 1801.0, VENTANA_INICIO - 1800.0, VENTANA_INICIO - 0.5, VENTANA_INICIO + 0.0,
                         VENTANA_FIN + 0.0, VENTANA_FIN + 0.5, VENTANA_FIN + 1800.0, VENTANA_FIN + 1800.5]))
    assert t.tolist() == [FUERA, "antes", "antes", "ventana", "ventana", "despues", "despues", FUERA]


def cargar():
    """Conexiones de los dos pcaps con pcap, estado en L y exclusion adicional."""
    exclusiones = pd.read_csv("data/labeled/exclusiones_adicionales.csv")
    clave = pd.read_csv("data/weka/ddos_full_clave.csv", usecols=["origen", "uid_ref"])
    en_l = set(zip(clave["origen"], clave["uid_ref"]))
    extra = dict(zip(zip(exclusiones["origen"], exclusiones["uid_ref"]), exclusiones["motivo"]))
    partes = []
    for pcap in PCAPS:
        d = pd.read_csv(f"data/labeled/{pcap}_labeled.csv", low_memory=False)
        # Las etiquetas del CSV deben ser las que dan las reglas actuales
        rehecho = label_ddos(read_conn_log(f"data/zeek/{pcap}_conn.log"))
        if rehecho["label"].tolist() != d["label"].tolist():
            raise SystemExit(f"PARADA: las etiquetas de {pcap} no coinciden con las reglas actuales")
        d["pcap"] = pcap
        pares = list(zip(d["pcap"], d["uid"]))
        d["en_L"] = [p in en_l for p in pares]
        d["exclusion_adicional"] = [extra.get(p, "") for p in pares]
        partes.append(d)
    d = pd.concat(partes, ignore_index=True)
    d["motivo"] = d["motivo"].fillna("")
    return d


def ejecutar_zeek():
    repo = repo_en_wsl()
    comando = (f"set -e; rm -rf /tmp/zeek_f; mkdir /tmp/zeek_f; cd /tmp/zeek_f; /opt/zeek/bin/zeek -C "
               f"-r {repo}/data/pcaps/Friday-WorkingHours.pcap -f 'host {IP_ATACANTE}'; cp conn.log {repo}/{LOG_VIERNES}\n")
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=comando.encode(), check=True)


def viernes_completo():
    """Conexiones del viernes con 172.16.0.1, con etiqueta y tramo."""
    v = label_ddos(read_conn_log(LOG_VIERNES))
    v["ts"] = v["ts"].astype(float)
    v["id.resp_p"] = v["id.resp_p"].astype(int)
    v["tramo"] = tramo(v["ts"])
    return v


if __name__ == "__main__":
    demo()
    inicio = time.perf_counter()
    t_zeek = None
    if "--zeek" in sys.argv or not os.path.exists(LOG_VIERNES):
        ejecutar_zeek()
        t_zeek = round(time.perf_counter() - inicio, 1)
    todas = cargar()
    todas["tramo"] = tramo(todas["ts"].astype(float))
    d = todas[(todas["id.orig_h"] == IP_ATACANTE) & (todas["tramo"] != FUERA)].copy()

    grupos = (d.groupby(COLUMNAS_GRUPO + ["exclusion_adicional", "en_L"], dropna=False).size()
              .rename("conexiones").reset_index())
    grupos["tramo"] = pd.Categorical(grupos["tramo"], TRAMOS, ordered=True)
    grupos = grupos.sort_values(["tramo", "conexiones"], ascending=[True, False])
    grupos.to_csv(f"{DIR}/f_origen_172_16_0_1.csv", index=False, lineterminator="\n")

    victima = (d["id.resp_h"] == IP_VICTIMA)
    tcp80 = victima & (d["proto"] == "tcp") & (d["id.resp_p"] == 80)
    benignas = d[victima & (d["label"] == ETIQUETA_BENIGNA)]
    benignas.sort_values("ts")[["pcap", "tramo", "ts", "uid", "id.orig_p", "id.resp_p", "proto", "service", "duration", "orig_bytes",
                                "resp_bytes", "conn_state", "history", "en_L"]].to_csv(
        f"{DIR}/f_benign_hacia_victima.csv", index=False, lineterminator="\n")

    # Lo que no recoge el filtro: Zeek lo orienta al reves o empieza fuera del tramo
    en_sentido_contrario = todas[(todas["id.resp_h"] == IP_ATACANTE) & (todas["tramo"] != FUERA)]
    sin_tramo = todas[(todas["id.orig_h"] == IP_ATACANTE) & (todas["tramo"] == FUERA)]
    final = sin_tramo["ts"].astype(float) + pd.to_numeric(sin_tramo["duration"], errors="coerce").fillna(0)
    entran = sin_tramo[(sin_tramo["ts"].astype(float) < VENTANA_INICIO - MARGEN_CONTIGUO)
                       & (final >= VENTANA_INICIO - MARGEN_CONTIGUO)]

    # Viernes completo: los dos margenes enteros, y comprobacion en lo que cubre ddos_ventana
    viernes = viernes_completo()
    origen = viernes[viernes["id.orig_h"] == IP_ATACANTE]
    v = origen[origen["tramo"] != FUERA]
    grupos_v = (v.groupby(COLUMNAS_GRUPO).agg(conexiones=("uid", "size"), primera=("ts", "min"), ultima=("ts", "max"))
                .reset_index())
    grupos_v["tramo"] = pd.Categorical(grupos_v["tramo"], TRAMOS, ordered=True)
    grupos_v = grupos_v.sort_values(["tramo", "conexiones"], ascending=[True, False])
    grupos_v.to_csv(f"{DIR}/f_origen_viernes_completo.csv", index=False, lineterminator="\n")
    benignas_v = v[(v["id.resp_h"] == IP_VICTIMA) & (v["label"] == ETIQUETA_BENIGNA)]
    respondedor_v = viernes[(viernes["id.resp_h"] == IP_ATACANTE) & (viernes["tramo"] != FUERA)]
    previas = origen[origen["ts"] < VENTANA_INICIO]["ts"]

    fuente = todas[(todas["pcap"] == "ddos_ventana") & (todas["id.orig_h"] == IP_ATACANTE)]
    comunes = (origen["ts"] >= fuente["ts"].astype(float).min()) & (origen["ts"] <= fuente["ts"].astype(float).max())
    columnas = ["proto", "id.resp_h", "label", "motivo"]
    comparacion = pd.concat([fuente.groupby(columnas).size().rename("referencia"),
                             origen[comunes].groupby(columnas).size().rename("viernes")], axis=1).fillna(0).astype(int)
    if (comparacion["referencia"] != comparacion["viernes"]).any():
        raise SystemExit(f"PARADA: el log del viernes no coincide con la referencia:\n{comparacion}")

    cobertura = todas.groupby("pcap")["ts"].agg(["min", "max"]).astype(float)
    pedido = (VENTANA_INICIO - MARGEN_CONTIGUO, VENTANA_FIN + MARGEN_CONTIGUO)
    lineas = ["f) ORIGEN DEL ATAQUE (id.orig_h = 172.16.0.1; tramo segun el ts de inicio de Zeek)",
              f"   Ventana {VENTANA_INICIO}..{VENTANA_FIN}; pedido {pedido[0]}..{pedido[1]}",
              *[f"   Cobertura de {p}: {f['min']:.6f}..{f['max']:.6f}" for p, f in cobertura.iterrows()],
              f"   Conexiones: {len(d)}; por tramo: {d['tramo'].value_counts().reindex(TRAMOS).fillna(0).astype(int).to_dict()}", "",
              grupos.to_string(index=False), "",
              f"   Hacia {IP_VICTIMA} que no son TCP/80: {int((victima & ~tcp80).sum())}",
              f"   Hacia otros destinos: {int((~victima).sum())}",
              f"   BENIGN hacia {IP_VICTIMA}: {len(benignas)}; por tramo: {benignas['tramo'].value_counts().reindex(TRAMOS).fillna(0).astype(int).to_dict()}",
              f"   Con 172.16.0.1 como respondedor en los mismos tramos: {len(en_sentido_contrario)}",
              f"   Empiezan antes del tramo pedido y terminan dentro: {len(entran)}", "",
              "--- Viernes completo (Zeek con filtro host 172.16.0.1; margenes de 1800 s enteros)",
              f"   Conexiones de 172.16.0.1 en los tramos: {len(v)}; por tramo: {v['tramo'].value_counts().reindex(TRAMOS).fillna(0).astype(int).to_dict()}", "",
              grupos_v.to_string(index=False, float_format=lambda x: f"{x:.6f}"), "",
              f"   BENIGN hacia {IP_VICTIMA}: {len(benignas_v)}",
              f"   Con 172.16.0.1 como respondedor: {len(respondedor_v)}",
              f"   Ultima conexion de 172.16.0.1 antes de la ventana: {previas.max():.6f} ({VENTANA_INICIO - previas.max():.1f} s antes)",
              "   Comprobacion en el intervalo de ddos_ventana (recuentos iguales a la referencia):",
              comparacion.to_string(), "",
              f"Tiempo: Zeek {t_zeek if t_zeek is not None else 'no repetido'} s; total {round(time.perf_counter() - inicio, 1)} s"]
    open(f"{DIR}/resumen_f.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lineas) + "\n")
    print("\n".join(lineas))
    if len(en_sentido_contrario):
        print(en_sentido_contrario.groupby(["tramo", "proto", "id.orig_h", "id.resp_p", "label", "motivo"]).size().to_string())
