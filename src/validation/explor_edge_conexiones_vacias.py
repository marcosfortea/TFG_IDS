"""EXPLORATORIO POSTERIOR (20/11, ver docs/bitacora.md): hechos medidos de las 19 conexiones con orig_bytes = 0 de la captura de
viabilidad de 2a (Edge, 10.0.1.10 -> puerto 80), frente a las 27 con peticion. No da causas.
Por conexion: instante de inicio relativo al primer paquete del pcap, conn_state, historia, duracion, paquetes y bytes, quien envia
el primer FIN (o RST) y cuando (desde el SYN y desde el ultimo paquete con datos), y las distancias en inicio a la conexion con
peticion mas cercana anterior y posterior. Salidas en results/viab_2a/. Desde la raiz: python -m src.validation.explor_edge_conexiones_vacias"""
import io
import subprocess

import numpy as np
import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.validation.piloto_contexto_n import EJECUCIONES
from src.validation.validate_truncator import repo_en_wsl

SALIDA = "results/viab_2a"
cfg = EJECUCIONES["viab_2a"]
CAMPOS = ["frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin",
          "tcp.flags.reset", "tcp.len"]
orden = f'tshark -r {repo_en_wsl()}/{cfg["pcap"]} -Y "tcp" -T fields -E separator=, ' + " ".join(f"-e {c}" for c in CAMPOS) + "\n"
salida = subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=orden.encode(), capture_output=True, check=True).stdout.decode()
p = pd.read_csv(io.StringIO(salida), names=CAMPOS)
t0 = p["frame.time_epoch"].min()

conn = read_conn_log(cfg["conn_log_ref"])
conn = conn[(conn["id.orig_h"] == cfg["legitimo_ip"]) & (conn["id.resp_p"].astype(int) == 80)].copy()
filas = []
conn = conn.reset_index(drop=True)
for i, r in conn.iterrows():
    op = int(r["id.orig_p"])
    f = p[((p["tcp.srcport"] == op) & (p["tcp.dstport"] == 80)) | ((p["tcp.srcport"] == 80) & (p["tcp.dstport"] == op))]
    f = f[(f["ip.src"] == r["id.orig_h"]) | (f["ip.dst"] == r["id.orig_h"])]
    ts0 = float(r["ts"])
    f = f[f["frame.time_epoch"] >= ts0 - 1e-6]
    cierre = f[(f["tcp.flags.fin"] == 1) | (f["tcp.flags.reset"] == 1)].sort_values("frame.time_epoch")
    datos = f[f["tcp.len"] > 0]
    fila = {"inicio_s": ts0 - t0, "puerto_origen": op, "conn_state": r["conn_state"], "history": r["history"],
            "duracion_s": float(r["duration"]), "orig_pkts": int(r["orig_pkts"]), "resp_pkts": int(r["resp_pkts"]),
            "orig_bytes": int(r["orig_bytes"]), "resp_bytes": int(float(r["resp_bytes"])) if str(r["resp_bytes"]) not in ("nan", "-") else 0,
            "n_fin_rst": len(cierre)}
    if len(cierre):
        c = cierre.iloc[0]
        fila.update(primer_cierre="cliente" if c["ip.src"] == r["id.orig_h"] else "servidor",
                    tipo_cierre="RST" if c["tcp.flags.reset"] == 1 else "FIN",
                    s_desde_syn_a_primer_cierre=c["frame.time_epoch"] - ts0,
                    s_desde_ultimo_dato_a_primer_cierre=(c["frame.time_epoch"] - datos["frame.time_epoch"].max()) if len(datos) else np.nan)
    filas.append(fila)
d = pd.DataFrame(filas).sort_values("inicio_s").reset_index(drop=True)
d["con_peticion"] = d["orig_bytes"] > 0
ini = d["inicio_s"].to_numpy()
fin = ini + d["duracion_s"].to_numpy()
pet = np.where(d["con_peticion"])[0]
for i in range(len(d)):
    ant = pet[pet < i]
    pos = pet[pet > i]
    d.loc[i, "s_a_peticion_anterior_(inicio-inicio)"] = ini[i] - ini[ant[-1]] if len(ant) and not d.loc[i, "con_peticion"] else np.nan
    d.loc[i, "s_a_peticion_posterior_(inicio-inicio)"] = ini[pos[0]] - ini[i] if len(pos) and not d.loc[i, "con_peticion"] else np.nan
    d.loc[i, "otras_abiertas_al_iniciar"] = int(((ini < ini[i]) & (fin > ini[i])).sum())
d.to_csv(f"{SALIDA}/edge_conexiones_exploratorio.csv", index=False, lineterminator="\n")
pd.set_option("display.width", 250, "display.max_columns", 30, "display.max_rows", 100)
print(d.round(4).to_string())
for nombre, g in d.groupby("con_peticion"):
    print("\n== con_peticion =", nombre, "n =", len(g))
    print(g["conn_state"].value_counts().to_dict(), g["history"].value_counts().to_dict())
    print(g[["duracion_s", "orig_pkts", "resp_pkts", "resp_bytes", "s_desde_syn_a_primer_cierre", "s_desde_ultimo_dato_a_primer_cierre"]].describe().loc[["min", "50%", "max"]].round(4).to_string())
    print("primer cierre:", g.groupby(["primer_cierre", "tipo_cierre"]).size().to_dict())

# Resumen de la pareja mas cercana (en inicio) con peticion para cada conexion vacia: antes/despues, distancia, y diferencia de fin
vac = d[~d["con_peticion"]]
res = []
for i, r in vac.iterrows():
    j = (d.loc[d["con_peticion"], "inicio_s"] - r["inicio_s"]).abs().idxmin()
    q = d.loc[j]
    res.append({"inicio_vacia_s": r["inicio_s"], "pareja_inicio_s": q["inicio_s"], "vacia_se_abre": "despues" if r["inicio_s"] > q["inicio_s"] else "antes",
                "distancia_inicio_s": abs(r["inicio_s"] - q["inicio_s"]), "dur_vacia_s": r["duracion_s"], "dur_pareja_s": q["duracion_s"],
                "fin_vacia_menos_fin_pareja_s": (r["inicio_s"] + r["duracion_s"]) - (q["inicio_s"] + q["duracion_s"])})
res = pd.DataFrame(res)
res.to_csv(f"{SALIDA}/edge_vacias_pareja_exploratorio.csv", index=False, lineterminator="\n")
print("\n", res.round(4).to_string())
print(res["vacia_se_abre"].value_counts().to_dict(), "| distancia inicio min/med/max:", res["distancia_inicio_s"].agg(["min", "median", "max"]).round(4).to_dict())
print("peticiones sin vacia a <0,4 s:", int((d[d["con_peticion"]]["inicio_s"].apply(lambda x: (vac["inicio_s"] - x).abs().min())) .gt(0.4).sum()))
