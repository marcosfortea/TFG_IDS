"""Generacion de ARFF para Weka.

- escribir_arff: ARFF de flujo completo a partir de CSV etiquetados (el de la
  referencia J48 del 05/10).
- construir_arff: ARFF de un N del barrido (o "full"), con las mismas
  conexiones y en el mismo orden para todos los N, y un CSV de clave alineado
  fila a fila.

Se ejecuta desde la raiz del repo: python -m src.ml.prepare_weka <n|full>"""
import os
import sys

import numpy as np
import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.ml.config_barrido import KERBEROS_FRAGMENTADAS, PCAPS, POLITICA_AUSENTES
from src.ml.exclusiones import MOTIVO_FRAGMENTACION, MOTIVO_NO_TRUNCABLE, RUTA_EXCLUSIONES
from src.ml.weka_schema import (
    ATRIBUTOS_NUMERICOS,
    DOMINIO_CLASE,
    DOMINIO_CONN_STATE,
    DOMINIO_PROTO,
    DOMINIO_SERVICE,
)

pd.set_option("display.max_columns", None)
pd.set_option("display.max_rows", None)
pd.set_option("display.width", 200)


def inspeccionar(ruta_csv):
    df = pd.read_csv(ruta_csv, low_memory=False)
    print("Filas:", len(df))

    print()
    print("=== Columnas y dtype ===")
    print(df.dtypes)

    print()
    print("=== Recuento de label ===")
    print(df["label"].value_counts(dropna=False))

    print()
    print('=== Celdas "-", NaN o "(empty)" por label ===')
    as_str = df.astype(str)
    faltantes = pd.DataFrame({
        "-": as_str.eq("-").groupby(df["label"]).sum().stack(),
        "NaN": df.isna().groupby(df["label"]).sum().stack(),
        "(empty)": as_str.eq("(empty)").groupby(df["label"]).sum().stack(),
    }).swaplevel().sort_index()
    print(faltantes)

    for col in ["proto", "conn_state", "service"]:
        print()
        print(f"=== {col}: valores por label ===")
        print(pd.crosstab(df[col].fillna("NaN"), df["label"], margins=True))

    print()
    print("=== history ===")
    print("Distintos en total:", df["history"].nunique(dropna=False))
    for label, grupo in df.groupby("label"):
        print(f"--- {label}: {grupo['history'].nunique(dropna=False)} distintos; top 15 ---")
        print(grupo["history"].value_counts(dropna=False).head(15))

    for col in ["missed_bytes", "local_orig", "local_resp", "tunnel_parents"]:
        print()
        print(f"=== {col} ===")
        print(df[col].value_counts(dropna=False))


def _validar_dominio(df, col, dominio):
    fuera = sorted(set(df[col].astype(str)) - set(dominio))
    if fuera:
        raise ValueError(f"{col}: valores fuera de dominio {fuera}")


def _atributos_weka(df):
    """Lista blanca, NaN y dominios, comunes a todos los ARFF. Devuelve la tabla
    en el orden de los atributos y el numero de filas con service "other"."""
    df = df[["proto", "service", "conn_state", *ATRIBUTOS_NUMERICOS, "label"]].copy()
    df[ATRIBUTOS_NUMERICOS] = df[ATRIBUTOS_NUMERICOS].fillna(0)

    service = df["service"].fillna("none").str.replace(",", "_")
    fuera = ~service.isin(DOMINIO_SERVICE)
    df["service"] = service.mask(fuera, "other")

    _validar_dominio(df, "proto", DOMINIO_PROTO)
    _validar_dominio(df, "conn_state", DOMINIO_CONN_STATE)
    _validar_dominio(df, "label", DOMINIO_CLASE)

    if df.isna().any().any() or df.astype(str).eq("?").any().any():
        raise ValueError("Quedan NaN o ? en los datos")
    return df, int(fuera.sum())


def _escribir(df, ruta_arff, relacion):
    """Escribe el ARFF con las declaraciones @attribute de weka_schema.py,
    nunca de los datos."""
    atributos = [
        ("proto", DOMINIO_PROTO),
        ("service", DOMINIO_SERVICE),
        ("conn_state", DOMINIO_CONN_STATE),
        *[(c, None) for c in ATRIBUTOS_NUMERICOS],
        ("class", DOMINIO_CLASE),
    ]

    os.makedirs(os.path.dirname(ruta_arff), exist_ok=True)
    with open(ruta_arff, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"@relation {relacion}\n\n")
        for nombre, dominio in atributos:
            tipo = "numeric" if dominio is None else "{" + ",".join(dominio) + "}"
            f.write(f"@attribute {nombre} {tipo}\n")
        f.write("\n@data\n")
        df.to_csv(f, header=False, index=False, lineterminator="\n")


def escribir_arff(rutas_csv, ruta_arff, relacion):
    """rutas_csv: lista de CSV etiquetados. Se concatenan con una columna
    "origen" (nombre del fichero), solo para trazabilidad: no entra en el ARFF."""
    df = pd.concat(
        [pd.read_csv(r, low_memory=False).assign(origen=os.path.basename(r)) for r in rutas_csv],
        ignore_index=True,
    )
    print("Filas antes de quitar EXCLUIDO:", len(df))
    print(pd.crosstab(df["origen"], df["label"], margins=True))
    df = df[df["label"] != "EXCLUIDO"]
    print("Filas despues de quitar EXCLUIDO:", len(df))
    origen = df["origen"]

    df, n_other = _atributos_weka(df)
    print("Filas de service cambiadas a other:", n_other)
    _escribir(df, ruta_arff, relacion)

    print("Instancias escritas por origen y clase:")
    print(pd.crosstab(origen, df["label"], margins=True))


# ---------------------------------------------------------------------------
# Constructor de los ARFF del barrido
# ---------------------------------------------------------------------------

TOTAL_L_ESPERADO = 154349  # 154.377 - 26 (fragmentacion_ip) - 2 (no_truncable); bitacora 2026-10-26
RELACION = "ddos"          # la misma para todos los n: ARFF comparables byte a byte
COLUMNAS_5TUPLA = ["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"]
COLUMNAS_FUENTE = ["proto", "service", "conn_state", *ATRIBUTOS_NUMERICOS]
TOLERANCIA_EMPAREJAMIENTO_US = 10
MOTIVOS_SOBRANTE_ADMITIDO = (MOTIVO_FRAGMENTACION, MOTIVO_NO_TRUNCABLE)


class ErrorConstruccion(RuntimeError):
    """Falla una comprobacion del constructor: se aborta con el detalle."""


def _claves(df):
    """5-tupla normalizada, ts como cadena con 6 decimales y ts en microsegundos."""
    ts = pd.to_numeric(df["ts"])
    return pd.DataFrame({
        "id.orig_h": df["id.orig_h"].astype(str).to_numpy(),
        "id.orig_p": pd.to_numeric(df["id.orig_p"]).astype(int).to_numpy(),
        "id.resp_h": df["id.resp_h"].astype(str).to_numpy(),
        "id.resp_p": pd.to_numeric(df["id.resp_p"]).astype(int).to_numpy(),
        "proto": df["proto"].astype(str).to_numpy(),
        "ts6": [f"{t:.6f}" for t in ts],
        "ts_us": np.round(ts.to_numpy() * 1_000_000).astype(np.int64),
    }, index=df.index)


def _referencia(pcaps, dir_labeled, ruta_exclusiones):
    """CSV etiquetados de referencia concatenados en el orden de pcaps, con la
    columna origen y las exclusiones adicionales aplicadas (pasan a EXCLUIDO)."""
    ref = pd.concat(
        [pd.read_csv(f"{dir_labeled}/{p}_labeled.csv", low_memory=False).assign(origen=p) for p in pcaps],
        ignore_index=True,
    )
    if ref.duplicated(["origen", "uid"]).any():
        raise ErrorConstruccion("uid repetido dentro de un mismo pcap de referencia")

    excl = pd.read_csv(ruta_exclusiones)
    excl = excl[excl["origen"].isin(pcaps)]
    m = ref.reset_index(names="i").merge(excl, left_on=["origen", "uid"], right_on=["origen", "uid_ref"],
                                         suffixes=("", "_excl"))
    if len(m) != len(excl):
        raise ErrorConstruccion(f"{len(excl) - len(m)} exclusiones no estan en la referencia")
    ref.loc[m["i"], "label"] = "EXCLUIDO"
    ref.loc[m["i"], "motivo"] = m["motivo_excl"].to_numpy()
    return ref


def _emparejar(ref_p, trunc, kerberos):
    """Pares (ref, trunc, paso) de un pcap. Paso 1: 5-tupla + ts con 6
    decimales. Paso 2 (solo con kerberos == "tolerancia", sobre los sobrantes
    del paso 1): misma 5-tupla, |dif. ts| <= 10 us y candidato unico."""
    kr, kt = _claves(ref_p), _claves(trunc)
    m = kr.reset_index(names="ref").merge(kt.reset_index(names="trunc"), on=COLUMNAS_5TUPLA + ["ts6"])
    repetidas_t = m.loc[m["trunc"].duplicated(keep=False), "trunc"].unique()
    repetidas_r = m.loc[m["ref"].duplicated(keep=False), "ref"].unique()
    if len(repetidas_t) or len(repetidas_r):
        raise ErrorConstruccion(
            f"emparejamiento duplicado: {len(repetidas_t)} filas truncadas con varias de referencia, "
            f"{len(repetidas_r)} de referencia con varias truncadas. Ejemplo:\n"
            + m[m["trunc"].isin(repetidas_t) | m["ref"].isin(repetidas_r)].head(6).to_string())
    pares = m[["ref", "trunc"]].assign(paso="exacto")

    if kerberos == "tolerancia":
        resto_r, resto_t = kr.drop(index=pares["ref"]), kt.drop(index=pares["trunc"])
        c = resto_r.reset_index(names="ref").merge(resto_t.reset_index(names="trunc"), on=COLUMNAS_5TUPLA)
        c = c[(c["ts_us_x"] - c["ts_us_y"]).abs() <= TOLERANCIA_EMPAREJAMIENTO_US]
        unicos = c[~c["ref"].duplicated(keep=False) & ~c["trunc"].duplicated(keep=False)]
        pares = pd.concat([pares, unicos[["ref", "trunc"]].assign(paso="tolerancia")], ignore_index=True)
    return pares


def construir_arff(n, ruta_arff, ruta_clave, *, pcaps=PCAPS, dir_labeled="data/labeled", dir_zeek="data/zeek",
                   ruta_exclusiones=RUTA_EXCLUSIONES, ruta_clave_full="data/weka/ddos_full_clave.csv",
                   politica_ausentes=POLITICA_AUSENTES, kerberos=KERBEROS_FRAGMENTADAS, total_esperado=None):
    """ARFF de un n del barrido (entero o "full") y su CSV de clave.

    Todas las salidas tienen las filas de la lista base L (referencia sin
    EXCLUIDO, en el orden de pcaps y de cada CSV), con la etiqueta de
    referencia y las caracteristicas de la fuente: el propio CSV con "full" o
    el conn.log truncado {dir_zeek}/{pcap}_n{n}_conn.log con n entero."""
    if politica_ausentes not in ("abortar", "none"):
        raise ValueError(f"POLITICA_AUSENTES desconocida: {politica_ausentes}")
    if kerberos not in ("excluir", "tolerancia"):
        raise ValueError(f"KERBEROS_FRAGMENTADAS desconocido: {kerberos}")
    completo = n == "full"

    # a) Lista base L
    ref = _referencia(pcaps, dir_labeled, ruta_exclusiones)
    en_l = ref["label"] != "EXCLUIDO"
    L = ref[en_l]
    print(f"[n={n}] Lista base L: {len(L)} filas; por clase: {L['label'].value_counts().to_dict()}")
    if total_esperado is not None and len(L) != total_esperado:
        raise ErrorConstruccion(f"L tiene {len(L)} filas y se esperaban {total_esperado}")

    # b-d) Fuente de caracteristicas y emparejamiento, pcap a pcap
    fuente = pd.DataFrame(index=ref.index, columns=COLUMNAS_FUENTE, dtype=object)
    emparejamiento = pd.Series("none", index=ref.index, dtype=object)
    resumen = {"exacto": 0, "tolerancia": 0, "none": 0}
    descartadas = {}
    for pcap in pcaps:
        ref_p = ref[ref["origen"] == pcap]
        if completo:
            fuente.loc[ref_p.index] = ref_p[COLUMNAS_FUENTE].to_numpy()
            emparejamiento.loc[ref_p.index] = "exacto"
            continue

        trunc = read_conn_log(f"{dir_zeek}/{pcap}_n{n}_conn.log")
        pares = _emparejar(ref_p, trunc, kerberos)
        fuente.loc[pares["ref"].to_numpy()] = trunc.loc[pares["trunc"], COLUMNAS_FUENTE].to_numpy()
        emparejamiento.loc[pares["ref"].to_numpy()] = pares["paso"].to_numpy()

        # Emparejadas con una fila EXCLUIDO: se descartan en (e)
        excluidas = ref_p.loc[pares["ref"]]
        for motivo, c in excluidas[excluidas["label"] == "EXCLUIDO"]["motivo"].fillna("").value_counts().items():
            clave = f"emparejada con EXCLUIDO/{motivo}"
            descartadas[clave] = descartadas.get(clave, 0) + int(c)

        # Truncadas sin pareja: solo se admiten si su 5-tupla es de una conexion
        # excluida por fragmentacion_ip o no_truncable
        sobrantes = trunc.drop(index=pares["trunc"])
        if len(sobrantes):
            k5 = list(zip(*[_claves(sobrantes)[c] for c in COLUMNAS_5TUPLA]))
            admitidas = ref_p[ref_p["motivo"].isin(MOTIVOS_SOBRANTE_ADMITIDO)]
            motivo_de = dict(zip(zip(*[_claves(admitidas)[c] for c in COLUMNAS_5TUPLA]), admitidas["motivo"]))
            sin_causa = [i for i, k in zip(sobrantes.index, k5) if k not in motivo_de]
            if sin_causa:
                raise ErrorConstruccion(
                    f"{pcap}: {len(sin_causa)} filas truncadas sin pareja y sin causa admitida:\n"
                    + sobrantes.loc[sin_causa, ["ts", *COLUMNAS_5TUPLA, "orig_pkts", "resp_pkts"]].head(10).to_string())
            for k in k5:
                clave = f"sobrante/{motivo_de[k]}"
                descartadas[clave] = descartadas.get(clave, 0) + 1

        # Filas de L sin pareja
        ausentes = ref_p[(ref_p["label"] != "EXCLUIDO") & ~ref_p.index.isin(pares["ref"])]
        if len(ausentes):
            if politica_ausentes == "abortar":
                raise ErrorConstruccion(
                    f"{pcap}: {len(ausentes)} filas de L sin pareja en el log truncado:\n"
                    + ausentes[["uid", "ts", *COLUMNAS_5TUPLA, "label"]].head(20).to_string())
            fila_none = {"service": "none", "conn_state": "NONE", **{c: 0 for c in ATRIBUTOS_NUMERICOS}}
            for c, v in fila_none.items():
                fuente.loc[ausentes.index, c] = v
            fuente.loc[ausentes.index, "proto"] = ausentes["proto"].to_numpy()

    # e) Salida en el orden de L, etiqueta de referencia
    fuente_l = fuente.loc[L.index]
    for paso in resumen:
        resumen[paso] = int((emparejamiento.loc[L.index] == paso).sum())
    tabla = fuente_l.copy()
    tabla[ATRIBUTOS_NUMERICOS] = tabla[ATRIBUTOS_NUMERICOS].apply(pd.to_numeric).astype(float)
    tabla["label"] = L["label"].to_numpy()
    tabla, n_other = _atributos_weka(tabla)

    pkts_fuente = tabla["orig_pkts"] + tabla["resp_pkts"]
    pkts_ref = pd.to_numeric(L["orig_pkts"]).fillna(0) + pd.to_numeric(L["resp_pkts"]).fillna(0)
    kl = _claves(L)
    clave = pd.DataFrame({
        "fila": np.arange(1, len(L) + 1),
        "origen": L["origen"].to_numpy(),
        "uid_ref": L["uid"].to_numpy(),
        "id.orig_h": kl["id.orig_h"].to_numpy(),
        "id.orig_p": kl["id.orig_p"].to_numpy(),
        "id.resp_h": kl["id.resp_h"].to_numpy(),
        "id.resp_p": kl["id.resp_p"].to_numpy(),
        "proto": kl["proto"].to_numpy(),
        "ts_ref": kl["ts6"].to_numpy(),
        "label": L["label"].to_numpy(),
        "emparejamiento": emparejamiento.loc[L.index].to_numpy(),
        "duration": tabla["duration"].to_numpy(),
        "conn_state": tabla["conn_state"].to_numpy(),
        "pkts_fuente": pkts_fuente.astype(int).to_numpy(),
        "pkts_ref": pkts_ref.astype(int).to_numpy(),
        "completa": True if completo else (pkts_ref <= n).to_numpy(),
    })

    # g) Invariantes frente a la clave de "full"
    if not completo:
        if not os.path.exists(ruta_clave_full):
            raise ErrorConstruccion(f"falta la clave de full ({ruta_clave_full}): construye antes n='full'")
        full = pd.read_csv(ruta_clave_full)
        if len(full) != len(clave):
            raise ErrorConstruccion(f"filas: full={len(full)}, n={n}: {len(clave)}")
        distintas = (full["uid_ref"].to_numpy() != clave["uid_ref"].to_numpy()) | \
                    (full["label"].to_numpy() != clave["label"].to_numpy())
        if distintas.any():
            raise ErrorConstruccion(f"{int(distintas.sum())} filas con uid_ref o label distinto de full")

    # f) Escritura
    _escribir(tabla, ruta_arff, RELACION)
    os.makedirs(os.path.dirname(ruta_clave), exist_ok=True)
    clave.to_csv(ruta_clave, index=False, lineterminator="\n")

    # h) Resumen
    print(f"[n={n}] Emparejadas (filas de L): exacto={resumen['exacto']}, tolerancia={resumen['tolerancia']}")
    print(f"[n={n}] Filas NONE: {resumen['none']}")
    print(f"[n={n}] Filas truncadas descartadas por motivo: {dict(sorted(descartadas.items()))}")
    print(f"[n={n}] Filas con service 'other': {n_other}")
    print(f"[n={n}] Total por clase: {tabla['label'].value_counts().to_dict()}; total: {len(tabla)}")
    return clave


if __name__ == "__main__":
    argumento = sys.argv[1]
    n = argumento if argumento == "full" else int(argumento)
    nombre = "full" if n == "full" else f"n{n}"
    construir_arff(n, f"data/weka/ddos_{nombre}.arff", f"data/weka/ddos_{nombre}_clave.csv",
                   total_esperado=TOTAL_L_ESPERADO)
