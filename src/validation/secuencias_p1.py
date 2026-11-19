"""EXPLORATORIO POSTERIOR (decision de Direccion, 19/11, punto 2): por que N* = 7 sin orig_bytes. Descriptivo, sobre
los datos ya existentes (def_1..def_8); no entra en el prerregistro ni cambia ningun resultado.

a) Secuencias mas frecuentes de los paquetes 1 a 8 de cada flujo, por clase, con sentido (C = cliente/origen,
   S = servidor/respuesta) y carga TCP de cada paquete, p. ej. "C0 S0 C0 C130 S238 ...", y su porcentaje.
b) MCC por N de {resp_bytes, orig_pkts, resp_pkts}, N = 4..8 (media [IC95], metodo principal), de p1_ic95.csv.
c) Posicion y tamano de los paquetes con datos del servidor (cabeceras frente a cuerpo) en cada clase.

Paquetes: pcaps truncados a N = 8 ya existentes (data/truncados/def_k_n8_occ*.pcap) con tshark, igual que
tabla_paquetes_p1 (no se lee la carga util). Desde la raiz: python -m src.validation.secuencias_p1"""
import os

import pandas as pd

from src.validation.analisis_loo import DEFINITIVAS
from src.validation.figuras_loo import c, escribir_tabla, ic as fmt_ic
from src.validation.tabla_paquetes_p1 import correr_tshark, paquetes_de

N = 8
SALIDA = "results/def_loo_p1/exploratorio_n7"
CLASES = ["ataque", "legitimo"]


def tokens(p):
    p = p[p["clase"].isin(CLASES)].sort_values(["ejecucion", "flujo", "k"]).copy()
    p["tok"] = p["sentido"].map({"origen→respuesta": "C", "respuesta→origen": "S"}) + p["tcp.len"].astype(int).astype(str)
    return p


def top_secuencias(p, top=5):
    s = p.groupby(["ejecucion", "flujo", "clase"])["tok"].agg(" ".join).reset_index()
    filas = []
    for clase in CLASES:
        v = s[s["clase"] == clase]["tok"].value_counts()
        total = int(v.sum())
        for rango, (seq, n) in enumerate(v.head(top).items(), start=1):
            filas.append({"clase": clase, "rango": rango, "secuencia": seq, "flujos": int(n), "porcentaje": c(100 * n / total, 1)})
        filas.append({"clase": clase, "rango": "top 5", "secuencia": "(suma de las 5 más frecuentes)",
                      "flujos": int(v.head(top).sum()), "porcentaje": c(100 * v.head(top).sum() / total, 1)})
        filas.append({"clase": clase, "rango": "total", "secuencia": f"({len(v)} secuencias distintas)", "flujos": total, "porcentaje": c(100, 1)})
    return pd.DataFrame(filas)


def paquetes_datos_servidor(p):
    """Para cada clase y orden del paquete con datos del servidor (1.o, 2.o...): posicion k y carga TCP."""
    d = p[(p["sentido"] == "respuesta→origen") & (p["tcp.len"] > 0)].copy()
    d["orden"] = d.groupby(["ejecucion", "flujo"]).cumcount() + 1
    filas = []
    for (clase, orden), g in d.groupby(["clase", "orden"]):
        flujos_clase = p[p["clase"] == clase][["ejecucion", "flujo"]].drop_duplicates().shape[0]
        filas.append({"clase": clase, "paquete con datos del servidor": f"{orden}.º", "flujos": len(g),
                      "% de flujos de la clase": c(100 * len(g) / flujos_clase, 1),
                      "posición k (mín / mediana / máx)": f"{g['k'].min()} / {c(g['k'].median(), 1)} / {g['k'].max()}",
                      "carga TCP (mín / mediana / máx)": f"{g['tcp.len'].min()} / {c(g['tcp.len'].median(), 1)} / {g['tcp.len'].max()}",
                      "valores distintos de la carga": g["tcp.len"].nunique()})
    return pd.DataFrame(filas)


def distribucion_posiciones(p):
    d = p[(p["sentido"] == "respuesta→origen") & (p["tcp.len"] > 0)].copy()
    d["orden"] = d.groupby(["ejecucion", "flujo"]).cumcount() + 1
    r = d.groupby(["clase", "orden", "k"]).size().rename("flujos").reset_index()
    return r


def resto_n4_a_8():
    ic_df = pd.read_csv("results/def_loo_p1/p1_ic95.csv", dtype={"N": str})
    ic_df = ic_df[(ic_df.muestreo == "union") & (ic_df.ic == "t7") & (ic_df.conjunto == "comportamiento_resto")].set_index("N")
    return pd.DataFrame([{"N": n, "MCC medio [IC95], {resp_bytes, orig_pkts, resp_pkts}": fmt_ic(*ic_df.loc[n][["media", "ic95_inf", "ic95_sup"]].astype(float)),
                          "desviación típica": c(float(ic_df.loc[n]["sd"]))} for n in map(str, range(4, 9))])


if __name__ == "__main__":
    os.makedirs(SALIDA, exist_ok=True)
    todos = []
    for e in DEFINITIVAS:
        correr_tshark(e, N)
        p, info = paquetes_de(e, N)
        print(e, info, flush=True)
        todos.append(p)
    p = tokens(pd.concat(todos, ignore_index=True))

    top = top_secuencias(p)
    escribir_tabla("sec_paquetes_1a8_top5_por_clase", top, SALIDA)
    escribir_tabla("datos_servidor_por_clase", paquetes_datos_servidor(p), SALIDA)
    distribucion_posiciones(p).to_csv(f"{SALIDA}/datos_servidor_posiciones.csv", index=False, sep=";", lineterminator="\n")
    escribir_tabla("resto_mcc_n4_a_8", resto_n4_a_8(), SALIDA)
    for t in ("sec_paquetes_1a8_top5_por_clase", "datos_servidor_por_clase", "resto_mcc_n4_a_8"):
        print(open(f"{SALIDA}/{t}.md", encoding="utf-8").read())
