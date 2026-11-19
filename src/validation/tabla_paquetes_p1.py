"""Punto 1(i) del prerregistro del 19/11 (docs/bitacora.md): tamano de los paquetes
1 a 6 de cada conexion TCP, por clase y sentido, con tshark sobre def_1..def_8.

Paquetes: los de los pcaps truncados a N = 6 ya existentes (data/truncados/def_k_n6_occ*.pcap);
cada fichero occ tiene una sola conexion por 5-tupla, asi que tcp.stream = conexion. El paquete k es el
k-esimo en el orden del fichero (los dos sentidos). La clase sale de label_fase2, emparejando cada flujo de
tshark con el conn.log truncado por 5-tupla y ts mas cercano (tolerancia 1 ms). No se lee carga util.
ANALISIS POSTERIOR a los resultados de LOIC (exploratorio en el sentido del prerregistro).

Desde la raiz: python -m src.validation.tabla_paquetes_p1"""
import glob
import os
import re
import subprocess
import sys

import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2
from src.validation.analisis_loo import DEFINITIVAS
from src.validation.figuras_loo import escribir_tabla
from src.validation.piloto_contexto_n import EJECUCIONES, contexto_de_ejecucion
from src.validation.validate_truncator import repo_en_wsl

SALIDA = "results/def_loo_p1"
def dir_tshark(n):
    return f"data/tshark_n{n}"  # CSV intermedios, sin git


CAMPOS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "ip.len", "tcp.len", "tcp.stream"]
TOLERANCIA_S = 0.001


def occ_ficheros(e, n=6):
    return sorted(glob.glob(f"data/truncados/{e}_n{n}_occ*.pcap"), key=lambda f: int(re.search(r"occ(\d+)", f).group(1)))


def correr_tshark(e, n=6):
    os.makedirs(dir_tshark(n), exist_ok=True)
    repo = repo_en_wsl()
    campos = " ".join(f"-e {c}" for c in CAMPOS)
    orden = "".join(f"tshark -r {repo}/{f.replace(chr(92), '/')} -Y tcp -T fields -E separator=, {campos} "
                    f"> {repo}/{dir_tshark(n)}/{e}_occ{j}.csv\n" for j, f in enumerate(occ_ficheros(e, n), start=1))
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=orden.encode(), check=True)


def clave(ip1, p1, ip2, p2):
    a, b = f"{ip1}:{int(p1)}", f"{ip2}:{int(p2)}"
    return a + "|" + b if a < b else b + "|" + a


def paquetes_de(e, n=6):
    """Paquetes TCP (k <= n) de la ejecucion e con clase, sentido, longitud IP y carga TCP."""
    cfg = EJECUCIONES[e]
    ref = label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])
    conn = contexto_de_ejecucion(e, n, ref, reutilizar=True)
    n_no_tcp = int((conn["proto"] != "tcp").sum())
    conn = conn[conn["proto"] == "tcp"].copy()
    conn["ts"] = pd.to_numeric(conn["ts"])
    conn["clave"] = [clave(a, b, c, d) for a, b, c, d in zip(conn["id.orig_h"], conn["id.orig_p"], conn["id.resp_h"], conn["id.resp_p"])]

    trozos = []
    for j in range(1, len(occ_ficheros(e, n)) + 1):
        t = pd.read_csv(f"{dir_tshark(n)}/{e}_occ{j}.csv", header=None, names=CAMPOS)
        t["occ"] = j
        trozos.append(t)
    p = pd.concat(trozos, ignore_index=True)
    if p["ip.src"].isna().any():
        raise RuntimeError(f"{e}: paquetes TCP sin ip.src (IPv6?)")
    p = p.sort_values(["occ", "tcp.stream", "frame.number"]).reset_index(drop=True)
    p["k"] = p.groupby(["occ", "tcp.stream"]).cumcount() + 1
    if p["k"].max() > n:
        raise RuntimeError(f"{e}: hay flujos con mas de {n} paquetes en los pcaps n{n}")
    p["clave"] = [clave(a, b, c, d) for a, b, c, d in zip(p["ip.src"], p["tcp.srcport"], p["ip.dst"], p["tcp.dstport"])]

    # ts de la conexion = el del PRIMER paquete en orden de fichero (como Zeek), no el minimo: el pcap tiene
    # timestamps no monotonos (def_3: paquetes 3-6 con ts 72 ms anterior al SYN) y con el minimo no emparejan.
    flujos = p.groupby(["occ", "tcp.stream"]).agg(ts0=("frame.time_epoch", "first"), ts_min=("frame.time_epoch", "min"),
                                                  clave=("clave", "first")).reset_index()
    no_monotono = int((flujos["ts0"] - flujos["ts_min"] > TOLERANCIA_S).sum())
    flujos = flujos.sort_values("ts0")
    emp = pd.merge_asof(flujos, conn.sort_values("ts")[["ts", "clave", "id.orig_h", "id.orig_p", "clase", "uid"]],
                        left_on="ts0", right_on="ts", by="clave", direction="nearest", tolerance=TOLERANCIA_S)
    if emp["uid"].isna().any() or emp["uid"].duplicated().any() or len(emp) != len(conn):
        raise RuntimeError(f"{e}: emparejamiento tshark-Zeek no 1:1 (flujos {len(emp)}, conexiones TCP {len(conn)}, "
                           f"sin pareja {int(emp['uid'].isna().sum())}, repetidas {int(emp['uid'].duplicated().sum())})")
    p = p.merge(emp[["occ", "tcp.stream", "id.orig_h", "id.orig_p", "clase"]], on=["occ", "tcp.stream"])
    es_origen = (p["ip.src"] == p["id.orig_h"]) & (p["tcp.srcport"] == p["id.orig_p"])
    p["sentido"] = es_origen.map({True: "origen→respuesta", False: "respuesta→origen"})
    p["ejecucion"] = e
    p["flujo"] = p["occ"].astype(str) + "-" + p["tcp.stream"].astype(str)
    return p[["ejecucion", "flujo", "clase", "k", "sentido", "ip.len", "tcp.len"]], {"flujos": len(emp), "no_tcp": n_no_tcp,
                                                                          "clases": emp["clase"].value_counts().to_dict(),
                                                                          "ts_no_monotono": no_monotono}


def resumir(p, por):
    g = p.groupby(por)
    r = g.agg(paquetes=("ip.len", "size"), ip_min=("ip.len", "min"), ip_mediana=("ip.len", "median"), ip_max=("ip.len", "max"),
              ip_distintos=("ip.len", "nunique"), carga_min=("tcp.len", "min"), carga_mediana=("tcp.len", "median"),
              carga_max=("tcp.len", "max"), carga_distintos=("tcp.len", "nunique")).reset_index()
    return r


def formato(r):
    r = r.copy()
    for c in r.columns:
        if c.endswith("mediana"):
            r[c] = r[c].map(lambda v: f"{v:.1f}".replace(".", ","))
    return r


if __name__ == "__main__":
    os.makedirs(SALIDA, exist_ok=True)
    todos, info = [], {}
    for e in DEFINITIVAS:
        correr_tshark(e)
        p, info[e] = paquetes_de(e)
        todos.append(p)
        print(e, info[e], flush=True)
    p = pd.concat(todos, ignore_index=True)
    p = p[p["clase"].isin(["ataque", "legitimo"])]
    orden = {"ataque": 0, "legitimo": 1}
    tabla = resumir(p, ["clase", "k", "sentido"]).sort_values(["clase", "k", "sentido"], key=lambda s: s.map(orden) if s.name == "clase" else s)
    escribir_tabla("tabla_tamano_paquetes_1a6", formato(tabla), SALIDA)
    por_ej = resumir(p, ["ejecucion", "clase", "k", "sentido"])
    escribir_tabla("tabla_tamano_paquetes_1a6_por_ejecucion", formato(por_ej), SALIDA)
    pd.DataFrame([{"ejecucion": e, "flujos_tcp": i["flujos"], "conexiones_no_tcp": i["no_tcp"], "flujos_ts_no_monotono": i["ts_no_monotono"], **{f"clase_{c}": n for c, n in i["clases"].items()}}
                  for e, i in info.items()]).to_csv(f"{SALIDA}/tabla_tamano_paquetes_1a6_control.csv", index=False, sep=";", lineterminator="\n")
    print(tabla.to_string(index=False))
