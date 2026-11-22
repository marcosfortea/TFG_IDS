"""Contraste del etiquetado de CICIDS2017 (viernes: ddos_ventana y benigno_1130_1330) con las etiquetas
corregidas de Liu et al. [8]. Criterios prerregistrados en docs/bitacora.md (2026-11-22, commit 8ede9a0).
Comprobacion del etiquetado posterior a los resultados: no cambia etiquetas ni resultados. Solo lee datos;
escribe en results/contraste_liu/.

Desde la raiz: python -m src.analysis.contraste_liu"""
import hashlib
import os

import numpy as np
import pandas as pd

from src.ml.config_barrido import PCAPS
from src.ml.exclusiones import RUTA_EXCLUSIONES
from src.ml.prepare_weka import _referencia

LIU = "data/externo/liu2022/friday.csv"
SHA_LIU = "ebd499e6f23bd59f9cb81bec28178491b02b925fa5640a24215c9437d79482d0"
SALIDA = "results/contraste_liu"
TOL = 1000  # us
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
VENTANAS = {"ddos_ventana": ("2017-07-07 18:50:00", "2017-07-07 19:24:57"),
            "benigno_1130_1330": ("2017-07-07 14:30:00", "2017-07-07 16:30:00")}  # UTC, [inicio, fin)


def us(s):
    return np.round(pd.to_numeric(s).fillna(0).to_numpy() * 1e6).astype(np.int64)


def clave_nd(proto, a, pa, b, pb):
    """5-tupla sin sentido: protocolo + extremos ordenados."""
    x = a.astype(str) + ":" + pa.astype(int).astype(str)
    y = b.astype(str) + ":" + pb.astype(int).astype(str)
    return proto.astype(str) + "|" + np.where(x < y, x + "|" + y, y + "|" + x)


def asignar(z, f):
    """Cada flujo f (clave, ini) a como mucho una conexion z (clave, ts, fin): la mas reciente con
    ts - TOL <= ini <= fin + TOL y ts <= ini + TOL. Devuelve f con la columna 'c' (indice de z o -1)."""
    m = f[["fi", "clave", "ini"]].merge(z[["c", "clave", "ts", "fin"]], on="clave")
    m = m[(m["ini"] >= m["ts"] - TOL) & (m["ini"] <= m["fin"] + TOL) & (m["ts"] <= m["ini"] + TOL)]
    m = m.sort_values("ts").drop_duplicates("fi", keep="last")
    return f.merge(m[["fi", "c"]], on="fi", how="left").fillna({"c": -1}).astype({"c": int})


def _autocomprobacion():
    z = pd.DataFrame({"c": [0, 1], "clave": ["k", "k"], "ts": [0, 10_000_000], "fin": [5_000_000, 20_000_000]})
    f = pd.DataFrame({"fi": [0, 1, 2, 3, 4], "clave": ["k", "k", "k", "k", "j"],
                      "ini": [500, 3_000_000, 10_000_000 - 800, 30_000_000, 0]})
    assert asignar(z, f)["c"].tolist() == [0, 0, 1, -1, -1]


def guardar(df, nombre):
    df.to_csv(f"{SALIDA}/{nombre}.csv", index=False, sep=";", lineterminator="\n")


def main():
    _autocomprobacion()
    with open(LIU, "rb") as fh:
        if hashlib.file_digest(fh, "sha256").hexdigest() != SHA_LIU:
            raise RuntimeError("SHA-256 de friday.csv distinto del prerregistrado")
    os.makedirs(SALIDA, exist_ok=True)

    # Conexiones de Zeek: las 157.367 (L + EXCLUIDO)
    ref = _referencia(PCAPS, "data/labeled", RUTA_EXCLUSIONES).reset_index(drop=True)
    L = ref["label"] != "EXCLUIDO"
    if L.sum() != 154349 or ref.loc[L, "label"].value_counts().to_dict() != {"DDoS": 94614, "BENIGN": 59735}:
        raise RuntimeError(f"lista L inesperada: {ref.loc[L, 'label'].value_counts().to_dict()}")
    z = pd.DataFrame({"c": ref.index, "ts": us(ref["ts"]), "label": ref["label"], "motivo": ref["motivo"],
                      "origen": ref["origen"], "orig_h": ref["id.orig_h"].astype(str), "orig_p": ref["id.orig_p"].astype(int),
                      "clave": clave_nd(ref["proto"].map(PROTO).fillna(-1).astype(int), ref["id.orig_h"], ref["id.orig_p"],
                                        ref["id.resp_h"], ref["id.resp_p"])})
    z["fin"] = z["ts"] + us(ref["duration"])

    # Flujos de [8]
    d = pd.read_csv(LIU, usecols=["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Label"])
    if len(d) != 547557:
        raise RuntimeError(f"friday.csv con {len(d)} filas")
    f = pd.DataFrame({"fi": d.index, "clave": clave_nd(d["Protocol"], d["Src IP"], d["Src Port"], d["Dst IP"], d["Dst Port"]),
                      "ini": pd.to_datetime(d["Timestamp"]).astype("datetime64[us]").astype("int64").to_numpy(),
                      "dur": d["Flow Duration"].astype("int64").to_numpy(), "liu": d["Label"],
                      "src_h": d["Src IP"].astype(str), "src_p": d["Src Port"].astype(int)})
    f = asignar(z, f)

    # Principal y continuaciones
    a = f[f["c"] >= 0].merge(z[["c", "ts", "orig_h", "orig_p"]], on="c")
    a["desfase"] = a["ini"] - a["ts"]
    cand = a[a["desfase"].abs() <= TOL].assign(ad=lambda x: x["desfase"].abs()).sort_values(["c", "ad", "ini"])
    multi = cand.groupby("c").size()
    pri = cand.drop_duplicates("c")
    cont = a[~a["fi"].isin(pri["fi"])]

    zl = z[L].copy()
    zl = zl.merge(pri[["c", "liu", "desfase", "src_h", "src_p"]], on="c", how="left")
    zl["sentido"] = np.where((zl["src_h"] == zl["orig_h"]) & (zl["src_p"] == zl["orig_p"]), "mismo", "invertido")

    # Sin pareja (a): ts dentro de un flujo de su 5-tupla que empezo antes
    sp = zl[zl["liu"].isna()][["c", "clave", "ts"]]
    cub = sp.merge(f[["clave", "ini", "dur"]], on="clave")
    cub = cub[(cub["ini"] < cub["ts"] - TOL) & (cub["ts"] <= cub["ini"] + cub["dur"] + TOL)]
    zl["cat"] = zl["liu"]
    zl.loc[zl["liu"].isna(), "cat"] = np.where(zl.loc[zl["liu"].isna(), "c"].isin(cub["c"]), "sin pareja (a)", "sin pareja (b)")

    # 1. Tabla nuestra etiqueta x [8]
    tabla = pd.crosstab(zl["label"], zl["cat"]).reset_index()
    guardar(tabla, "tabla_etiquetas")

    # 2. Acuerdo por clase
    filas = []
    for k, g in zl.groupby("label"):
        con = g[~g["cat"].str.startswith("sin pareja")]
        ac = int((con["cat"] == k).sum())
        filas.append({"clase": k, "conexiones": len(g), "acuerdo": ac, "desacuerdo": len(con) - ac,
                      "sin_pareja_a": int((g["cat"] == "sin pareja (a)").sum()), "sin_pareja_b": int((g["cat"] == "sin pareja (b)").sum()),
                      "pct_acuerdo": round(100 * ac / len(con), 4) if len(con) else np.nan})
    guardar(pd.DataFrame(filas), "acuerdo_por_clase")

    # 3. Continuaciones y conflictos (solo conexiones de L con principal)
    cl = cont.merge(zl[["c", "label", "liu"]].rename(columns={"liu": "liu_pri"}), on="c")
    cl = cl[cl["liu_pri"].notna()].assign(x=lambda t: t["liu"] != t["liu_pri"])
    g = cl.groupby("c").agg(label=("label", "first"), n=("fi", "size"), conflicto=("x", "any"))
    res = g.groupby("label").agg(conexiones_con_continuaciones=("n", "size"), continuaciones=("n", "sum"),
                                 conexiones_con_conflicto=("conflicto", "sum")).reset_index()
    guardar(res, "continuaciones_por_clase")
    guardar(cl[cl["liu"] != cl["liu_pri"]].groupby(["label", "liu_pri", "liu"]).size().rename("continuaciones").reset_index(),
            "conflictos_detalle")
    sp_cont = cont.merge(zl[zl["liu"].isna()][["c", "label", "cat"]], on="c").groupby(["label", "cat", "liu"]).size()
    guardar(sp_cont.rename("flujos").reset_index(), "flujos_asignados_a_sin_pareja")

    # 4. Desfase y sentido
    con = zl[zl["liu"].notna()]
    tramos = pd.cut(con["desfase"].abs(), [-1, 0, 1, 10, 100, 1000], labels=["0", "1", "2-10", "11-100", "101-1000"])
    guardar(pd.crosstab(con["label"], tramos).reset_index(), "desfase_tramos_us")
    q = con.groupby("label")["desfase"].quantile([0, .01, .5, .99, 1]).unstack().reset_index()
    guardar(q, "desfase_cuantiles_us")
    guardar(pd.crosstab(con["label"], con["sentido"]).reset_index(), "sentido_principal")
    guardar(pd.DataFrame({"conexiones_con_varios_flujos_a_1ms": [int((multi > 1).sum())]}), "principal_multiple")

    # 5. Cruce inverso
    fv = []
    for v, (i0, i1) in VENTANAS.items():
        t0, t1 = (np.datetime64(x, "us").astype(np.int64) for x in (i0, i1))
        fv.append(f[(f["ini"] >= t0) & (f["ini"] < t1)].assign(ventana=v))
    fv = pd.concat(fv).merge(z[["c", "label", "motivo"]], on="c", how="left")
    fv["destino"] = np.select([fv["c"] < 0, fv["label"] == "EXCLUIDO"],
                              ["sin conexion", "EXCLUIDO/" + fv["motivo"].fillna("").astype(str)], "asignado a L")
    guardar(fv.groupby(["ventana", "liu", "destino"]).size().rename("flujos").reset_index(), "cruce_inverso")

    pd.set_option("display.width", 250, "display.max_columns", 30)
    for fn in sorted(os.listdir(SALIDA)):
        print(f"\n== {fn}\n" + pd.read_csv(f"{SALIDA}/{fn}", sep=";").to_string(index=False))


if __name__ == "__main__":
    main()
