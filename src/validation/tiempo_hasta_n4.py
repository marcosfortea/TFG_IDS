"""Descriptivo (21/11, ver docs/bitacora.md): duration (ms) de los conn.log truncados a N = 4, por clase. Sin modelos.
 - LOIC def_1..def_8 (laboratorio): mismos conn.log truncados y mismo emparejamiento/etiquetado que el resto del analisis
   (contexto_de_ejecucion + label_fase2); solo clases ataque y legitimo; las 8 ejecuciones juntas, sin muestrear.
 - CICIDS2017: data/weka/ddos_n4_clave.csv (lista base L sin EXCLUIDO, etiqueta de referencia y duration del conn.log truncado).
Mediana, p90 (numpy, interpolacion lineal) y maximo, en milisegundos. duration = tiempo entre el primer y el ultimo paquete del flujo
truncado (si el flujo tiene menos de N paquetes, el del flujo completo). Desde la raiz: python -m src.validation.tiempo_hasta_n4"""
import os

import numpy as np
import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2
from src.validation.figuras_loo import c, escribir_tabla
from src.validation.piloto_contexto_n import EJECUCIONES, contexto_de_ejecucion

SALIDA = "results/tiempo_n4"
DEFS = [f"def_{k}" for k in range(1, 9)]


def resumen(nombre, clase, duracion_s, pkts):
    ms = pd.to_numeric(duracion_s, errors="coerce") * 1000
    v = ms.dropna().to_numpy()
    return {"conjunto": nombre, "clase": clase, "conexiones": len(ms), "duration_nula": int(ms.isna().sum()),
            "con_menos_de_4_paquetes": int((pkts < 4).sum()), "duration_cero": int((ms == 0).sum()),
            "mediana_ms": float(np.median(v)), "p90_ms": float(np.percentile(v, 90)), "max_ms": float(v.max())}


filas = []
partes = []
for e in DEFS:
    cfg = EJECUCIONES[e]
    ref = label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])
    d = contexto_de_ejecucion(e, 4, ref, reutilizar=True)
    partes.append(d[d["clase"].isin(["ataque", "legitimo"])].assign(ejecucion=e))
lab = pd.concat(partes)
pk = pd.to_numeric(lab["orig_pkts"]) + pd.to_numeric(lab["resp_pkts"])
for clase in ("ataque", "legitimo"):
    m = lab["clase"] == clase
    filas.append(resumen("LOIC laboratorio, def_1-def_8 (N = 4)", clase, lab.loc[m, "duration"], pk[m]))
for e in DEFS:  # por ejecucion (hechos para el registro)
    for clase in ("ataque", "legitimo"):
        m = (lab["ejecucion"] == e) & (lab["clase"] == clase)
        filas.append(resumen(f"{e} (N = 4)", clase, lab.loc[m, "duration"], pk[m]))

cl = pd.read_csv("data/weka/ddos_n4_clave.csv", dtype={"duration": float})
print("CICIDS emparejamiento:", cl["emparejamiento"].value_counts().to_dict(), "| etiquetas:", cl["label"].value_counts().to_dict())
for etq, clase in (("DDoS", "ataque (DDoS)"), ("BENIGN", "benigno")):
    m = cl["label"] == etq
    filas.append(resumen("CICIDS2017 (N = 4)", clase, cl.loc[m, "duration"], cl.loc[m, "pkts_fuente"]))

df = pd.DataFrame(filas)
os.makedirs(SALIDA, exist_ok=True)
df.to_csv(f"{SALIDA}/tiempo_n4_numerico.csv", index=False, lineterminator="\n")
t = pd.DataFrame([{"Conjunto": r.conjunto, "Clase": r.clase, "Conexiones": r.conexiones, "Con menos de 4 paquetes": r.con_menos_de_4_paquetes,
                   "duration nula": r.duration_nula, "duration = 0": r.duration_cero, "Mediana (ms)": c(r.mediana_ms, 3),
                   "p90 (ms)": c(r.p90_ms, 3), "Máximo (ms)": c(r.max_ms, 3)} for r in df.itertuples()])
escribir_tabla("tiempo_n4", t, SALIDA)
pd.set_option("display.width", 250, "display.max_columns", 30)
print(df.round(3).to_string())
