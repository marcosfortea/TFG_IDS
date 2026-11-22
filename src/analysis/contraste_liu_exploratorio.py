"""EXPLORATORIO POSTERIOR a los resultados del contraste con [8] (commit e418ffa), pedido por Direccion el 22/11.
Sin cambiar etiquetas ni resultados. Rehace el emparejamiento prerregistrado con las funciones de
src/analysis/contraste_liu.py (sin modificarlo) y describe las 533 DDoS cuyo principal es BENIGN:
interseccion con el sentido invertido, campos de nuestro conn.log completo (los del CSV etiquetado, que los
copia del conn.log), duracion y paquetes del principal en [8] y reparto por minuto.
Salida: results/contraste_liu/exploratorio/.

Desde la raiz: python -m src.analysis.contraste_liu_exploratorio"""
import os

import numpy as np
import pandas as pd

from src.analysis.contraste_liu import LIU, PROTO, TOL, asignar, clave_nd, us
from src.ml.config_barrido import PCAPS
from src.ml.exclusiones import RUTA_EXCLUSIONES
from src.ml.prepare_weka import _referencia

SALIDA = "results/contraste_liu/exploratorio"
NUM = ["orig_bytes", "resp_bytes", "orig_pkts", "dur_liu_us", "fwd_liu", "bwd_liu", "pkts_liu"]


def guardar(df, nombre):
    df.to_csv(f"{SALIDA}/{nombre}.csv", index=False, sep=";", lineterminator="\n")


def principales():
    ref = _referencia(PCAPS, "data/labeled", RUTA_EXCLUSIONES).reset_index(drop=True)
    z = pd.DataFrame({"c": ref.index, "ts": us(ref["ts"]),
                      "clave": clave_nd(ref["proto"].map(PROTO).fillna(-1).astype(int), ref["id.orig_h"], ref["id.orig_p"],
                                        ref["id.resp_h"], ref["id.resp_p"])})
    z["fin"] = z["ts"] + us(ref["duration"])
    d = pd.read_csv(LIU, usecols=["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration",
                                  "Total Fwd Packet", "Total Bwd packets", "Label"])
    f = pd.DataFrame({"fi": d.index, "clave": clave_nd(d["Protocol"], d["Src IP"], d["Src Port"], d["Dst IP"], d["Dst Port"]),
                      "ini": pd.to_datetime(d["Timestamp"]).astype("datetime64[us]").astype("int64").to_numpy(),
                      "liu": d["Label"], "src_h": d["Src IP"].astype(str), "src_p": d["Src Port"].astype(int),
                      "dur_liu_us": d["Flow Duration"], "fwd_liu": d["Total Fwd Packet"], "bwd_liu": d["Total Bwd packets"]})
    a = asignar(z, f)
    a = a[a["c"] >= 0].merge(z[["c", "ts"]], on="c")
    a["ad"] = (a["ini"] - a["ts"]).abs()
    pri = a[a["ad"] <= TOL].sort_values(["c", "ad", "ini"]).drop_duplicates("c")
    x = ref[ref["label"] == "DDoS"].reset_index(names="c").merge(pri.drop(columns=["ts"]), on="c")
    x["sentido"] = np.where((x["src_h"] == x["id.orig_h"].astype(str)) & (x["src_p"] == x["id.orig_p"].astype(int)), "mismo", "invertido")
    x["pkts_liu"] = x["fwd_liu"] + x["bwd_liu"]
    x["grupo"] = np.where(x["liu"] == "BENIGN", "desacuerdo (principal BENIGN)", "acuerdo (principal DDoS)")
    if len(x) != 94614:
        raise RuntimeError(f"{len(x)} DDoS con principal (se esperaban 94.614)")
    return x


def main():
    os.makedirs(SALIDA, exist_ok=True)
    x = principales()

    # 1. Interseccion desacuerdo x sentido
    guardar(pd.crosstab(x["grupo"], x["sentido"]).reset_index(), "interseccion_desacuerdo_sentido")

    # 2. Distribuciones (las 533 y, como referencia, las 94.081 en acuerdo)
    for col in ["conn_state", "history"]:
        guardar(x.groupby(["grupo", col]).size().rename("conexiones").reset_index(), f"distribucion_{col}")
    filas = []
    for (gr, g) in x.groupby("grupo"):
        for v in NUM:
            s = pd.to_numeric(g[v])
            filas.append({"grupo": gr, "variable": v, "n": len(s), "nulos": int(s.isna().sum()), "min": s.min(),
                          "p5": s.quantile(.05), "mediana": s.median(), "p95": s.quantile(.95), "max": s.max(),
                          "moda": s.mode().iloc[0]})
    guardar(pd.DataFrame(filas), "estadisticos_numericos")
    des = x[x["liu"] == "BENIGN"]
    for v in [v for v in NUM if v != "dur_liu_us"]:  # dur_liu_us: un valor distinto por conexion, solo estadisticos
        guardar(pd.to_numeric(des[v]).value_counts(dropna=False).rename_axis(v).rename("conexiones").reset_index()
                .sort_values(v), f"valores_533_{v}")

    # 3. Reparto por minuto (UTC, por el ts de Zeek)
    x["minuto_utc"] = pd.to_datetime(pd.to_numeric(x["ts"]), unit="s").dt.floor("min").dt.strftime("%H:%M")
    guardar(pd.crosstab(x["minuto_utc"], x["grupo"]).reset_index(), "por_minuto")

    pd.set_option("display.width", 250, "display.max_columns", 30, "display.max_rows", 300)
    for fn in sorted(os.listdir(SALIDA)):
        print(f"\n== {fn}\n" + pd.read_csv(f"{SALIDA}/{fn}", sep=";").to_string(index=False))


if __name__ == "__main__":
    main()
