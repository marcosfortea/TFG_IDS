"""Caracterizacion de las 8 definitivas (peticion de Direccion del 22/11). ANALISIS POSTERIOR a los resultados:
solo describe, no cambia ninguna decision ni resultado. Solo lee datos; escribe en results/caracterizacion/.

1. Tabla 13 recalculada: Zeek sobre el flujo completo (conn.log y http.log de prueba_fase1/zeek_def_k/, los
   conn_log_ref de EJECUCIONES), clase de label_fase2 (ataque / legitimo; sin_datos y otro aparte).
2. Tercer paquete: tshark (tcp.len, tcp.flags) sobre data/truncados/def_k_n6_occ*.pcap. Flujo = tcp.stream de
   cada occ; paquete k = k-esimo en orden de fichero; emparejado 1:1 con data/zeek/def_k_n6_conn.log como en
   src/validation/tabla_paquetes_p1.py. La salida de tshark se lee por stdout (no se escribe nada en data/).
3. TPR del LOO con N = 3 (comportamiento, union): results/def_loo/def_loo_j48.csv, y orig_bytes de
   data/zeek/def_k_n3_conn.log cruzado con el paquete 3 de tshark.

Desde la raiz: python -m src.analysis.caracterizacion_def"""
import io
import os
import subprocess

import numpy as np
import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2
from src.validation.analisis_loo import DEFINITIVAS
from src.validation.piloto_contexto_n import EJECUCIONES, contexto_de_ejecucion_desde
from src.validation.tabla_paquetes_p1 import TOLERANCIA_S, clave, occ_ficheros
from src.validation.validate_truncator import repo_en_wsl

SALIDA = "results/caracterizacion"
CLASES = ["ataque", "legitimo"]
ID = ["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]
CAMPOS_TSHARK = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.len",
                 "tcp.stream", "tcp.flags"]
BANDERAS = [(0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"), (0x20, "URG"), (0x40, "ECE"),
            (0x80, "CWR")]


def num(s):
    return pd.to_numeric(s, errors="coerce")


def guardar(df, nombre):
    df.to_csv(f"{SALIDA}/{nombre}.csv", index=False, sep=";", lineterminator="\n")


def referencia(e):
    cfg = EJECUCIONES[e]
    return label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])


def estadisticos(s):
    s = num(s)
    v = s.dropna()
    return {"n": len(s), "nulos": int(s.isna().sum()), "min": v.min(), "p5": v.quantile(0.05), "mediana": v.median(),
            "p95": v.quantile(0.95), "max": v.max(), "moda": v.mode().iloc[0]}


def banderas(x):
    x = int(str(x), 16)
    return "+".join(nombre for bit, nombre in BANDERAS if x & bit) or "ninguna"


# ---------- 1. Zeek sobre el flujo completo ----------
def parte1():
    conns, https = [], []
    for e in DEFINITIVAS:
        c = referencia(e).assign(ejecucion=e)
        h = read_conn_log(EJECUCIONES[e]["conn_log_ref"].replace("conn.log", "http.log")).assign(ejecucion=e)
        h = h.merge(c[["uid", "clase"]], on="uid", how="left")
        if h["clase"].isna().any():
            raise RuntimeError(f"{e}: {int(h['clase'].isna().sum())} filas de http.log sin conexion en conn.log")
        pet = h.assign(d=num(h["trans_depth"])).groupby("uid")["d"].max()
        c["peticiones"] = c["uid"].map(pet).fillna(0).astype(int)
        conns.append(c)
        https.append(h)
    conn, http = pd.concat(conns, ignore_index=True), pd.concat(https, ignore_index=True)

    guardar(conn.groupby(["ejecucion", "clase"]).size().unstack(fill_value=0).reset_index(), "conexiones_por_ejecucion")
    cl = conn[conn["clase"].isin(CLASES)].copy()
    cl["duration_ms"] = num(cl["duration"]) * 1000
    filas = [{"clase": k, "variable": v, **estadisticos(g[v])} for k, g in cl.groupby("clase")
             for v in ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "duration_ms", "peticiones"]]
    guardar(pd.DataFrame(filas), "estadisticos_flujo_completo")
    guardar(cl.groupby(["clase", "peticiones"]).size().rename("conexiones").reset_index(), "peticiones_por_conexion")
    guardar(conn.groupby(["clase", "conn_state"]).size().rename("conexiones").reset_index(), "conn_state_por_clase")
    guardar(http.groupby(["clase", "method", "uri"]).size().rename("peticiones").reset_index(), "http_metodo_ruta")
    ua = http.groupby(["ejecucion", "clase"]).agg(
        peticiones=("uid", "size"), ua_distintos=("user_agent", "nunique"),
        ua_distintos_con_firefox=("user_agent", lambda s: s[s.str.contains("Firefox", na=False)].nunique()),
        ua_mas_frecuente=("user_agent", lambda s: s.mode().iloc[0])).reset_index()
    guardar(ua, "user_agent_por_ejecucion")
    return cl


# ---------- 2. Tercer paquete con tshark ----------
def tshark(f):
    orden = (f"tshark -r {repo_en_wsl()}/{f.replace(chr(92), '/')} -Y tcp -T fields -E separator=, "
             + " ".join(f"-e {c}" for c in CAMPOS_TSHARK) + "\n")
    salida = subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=orden.encode(), capture_output=True, check=True).stdout
    return pd.read_csv(io.BytesIO(salida), header=None, names=CAMPOS_TSHARK, dtype={"tcp.flags": str})


def flujos_n6(e):
    """Por flujo TCP de los pcaps n6: clase, id de la conexion y sentido, carga y banderas de los paquetes 3 y 4."""
    ref = referencia(e)
    conn = contexto_de_ejecucion_desde(f"data/zeek/{e}_n6_conn.log", e, 6, ref)
    conn = conn[conn["proto"] == "tcp"].copy()
    conn["ts_num"] = num(conn["ts"])
    conn["clave"] = [clave(*r) for r in conn[ID].itertuples(index=False)]
    p = pd.concat([tshark(f).assign(occ=j) for j, f in enumerate(occ_ficheros(e), start=1)], ignore_index=True)
    p = p.sort_values(["occ", "tcp.stream", "frame.number"]).reset_index(drop=True)
    p["k"] = p.groupby(["occ", "tcp.stream"]).cumcount() + 1
    p["clave"] = [clave(a, b, c, d) for a, b, c, d in zip(p["ip.src"], p["tcp.srcport"], p["ip.dst"], p["tcp.dstport"])]
    fl = p.groupby(["occ", "tcp.stream"]).agg(ts0=("frame.time_epoch", "first"), clave=("clave", "first"),
                                              paquetes=("k", "max")).reset_index().sort_values("ts0")
    emp = pd.merge_asof(fl, conn.sort_values("ts_num")[["ts_num", "ts", "clave", *ID, "clase", "uid"]],
                        left_on="ts0", right_on="ts_num", by="clave", direction="nearest", tolerance=TOLERANCIA_S)
    if emp["uid"].isna().any() or emp["uid"].duplicated().any() or len(emp) != len(conn):
        raise RuntimeError(f"{e}: emparejamiento tshark-Zeek no 1:1 ({len(emp)} flujos, {len(conn)} conexiones TCP)")
    p = p.merge(emp[["occ", "tcp.stream", "id.orig_h", "id.orig_p"]], on=["occ", "tcp.stream"])
    p["sentido"] = np.where((p["ip.src"] == p["id.orig_h"]) & (p["tcp.srcport"] == p["id.orig_p"]), "cliente", "servidor")
    p["banderas"] = p["tcp.flags"].map(banderas)
    for k in (3, 4):
        q = p[p["k"] == k].set_index(["occ", "tcp.stream"])[["sentido", "tcp.len", "banderas"]].add_suffix(f"_{k}")
        emp = emp.join(q, on=["occ", "tcp.stream"])
    return emp.assign(ejecucion=e)


def parte2():
    fl = pd.concat([flujos_n6(e) for e in DEFINITIVAS], ignore_index=True)
    fl = fl[fl["clase"].isin(CLASES)].copy()
    fl["carga_3"] = np.where(fl["tcp.len_3"] > 0, "carga > 0", "carga 0")
    guardar(fl.groupby(["clase", "sentido_3", "carga_3", "banderas_3"], dropna=False).size().rename("flujos").reset_index(),
            "paquete3_por_clase")
    guardar(fl.groupby(["clase", "sentido_4"], dropna=False).size().rename("flujos").reset_index(), "paquete4_sentido_por_clase")
    guardar(fl.groupby(["clase", "sentido_3", "carga_3", "sentido_4"], dropna=False).size().rename("flujos").reset_index(),
            "paquete3_frente_a_paquete4")
    guardar(fl[(fl["clase"] == "ataque") & (fl["tcp.len_3"] > 0)].groupby(["ejecucion"]).size().rename("flujos").reset_index(),
            "paquete3_con_carga_ataque_por_ejecucion")
    return fl


# ---------- 3. TPR con N = 3 ----------
def parte3(fl):
    loo = pd.read_csv("results/def_loo/def_loo_j48.csv")
    loo = loo[(loo["conjunto"] == "comportamiento") & (loo["N"].astype(str) == "3") & (loo["muestreo"] == "union")]
    guardar(loo[["ejecucion_test", "TP", "FN", "FP", "TN", "TPR", "TNR", "MCC"]], "loo_n3_comportamiento")
    trozos = []
    for e in DEFINITIVAS:
        c3 = contexto_de_ejecucion_desde(f"data/zeek/{e}_n3_conn.log", e, 3, referencia(e))
        trozos.append(c3[["ts", *ID, "clase", "orig_bytes"]].assign(ejecucion=e))
    n3 = pd.concat(trozos, ignore_index=True)
    n3 = n3[n3["clase"].isin(CLASES)].copy()
    n3["orig_bytes_n3"] = num(n3["orig_bytes"]).fillna(0)
    n3["orig_bytes_n3_mayor_90"] = n3["orig_bytes_n3"] > 90
    guardar(n3.groupby(["ejecucion", "clase"])["orig_bytes_n3_mayor_90"].agg(conexiones="size", mayor_90="sum").reset_index(),
            "n3_orig_bytes_mayor_90_por_ejecucion")
    for col in ID:
        n3[col] = n3[col].astype(str)
        fl[col] = fl[col].astype(str)
    cruce = fl.merge(n3[["ejecucion", "ts", *ID, "orig_bytes_n3", "orig_bytes_n3_mayor_90"]],
                     on=["ejecucion", "ts", *ID], how="left", validate="1:1")
    if cruce["orig_bytes_n3"].isna().any():
        raise RuntimeError(f"{int(cruce['orig_bytes_n3'].isna().sum())} flujos n6 sin conexion en el conn.log n3")
    guardar(cruce.groupby(["clase", "sentido_3", "carga_3", "orig_bytes_n3_mayor_90"], dropna=False).size()
            .rename("flujos").reset_index(), "paquete3_frente_a_orig_bytes_n3")


if __name__ == "__main__":
    os.makedirs(SALIDA, exist_ok=True)
    parte1()
    print("parte 1 hecha", flush=True)
    fl = parte2()
    print("parte 2 hecha", flush=True)
    parte3(fl)
    print("parte 3 hecha", flush=True)
    pd.set_option("display.width", 250, "display.max_columns", 30, "display.max_rows", 200)
    for f in sorted(os.listdir(SALIDA)):
        print(f"\n== {f}\n" + pd.read_csv(f"{SALIDA}/{f}", sep=";").to_string(index=False))
