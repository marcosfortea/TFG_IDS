"""ARFF de contexto_8 para Fase 2 (laboratorio GNS3): un conn.log ya
etiquetado por label_fase2() y muestreado por muestreo_1a1(), sin truncado
ni emparejamiento por N (eso es de Fase 1). Reutiliza los dominios fijos de
weka_schema.py; misma clase BENIGN/DDoS para que el ARFF sea compatible con
el resto del pipeline de Weka."""
import os

import pandas as pd

from src.ml.weka_schema import DOMINIO_CLASE, DOMINIO_CONN_STATE, DOMINIO_PROTO, DOMINIO_SERVICE

ATRIBUTOS_CONTEXTO_8 = ["proto", "service", "conn_state", "duration"]
ATRIBUTOS_COMPORTAMIENTO = ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"]
# "comportamiento" es el del prerregistro del 09/11; los otros dos son del analisis posterior del 19/11
# (punto 1 del prerregistro): orig_bytes solo, y los otros tres atributos.
CONJUNTOS_COMPORTAMIENTO = {
    "comportamiento": ATRIBUTOS_COMPORTAMIENTO,
    "comportamiento_orig_bytes": ["orig_bytes"],
    "comportamiento_resto": ["resp_bytes", "orig_pkts", "resp_pkts"],
}
MAPA_CLASE = {"legitimo": "BENIGN", "ataque": "DDoS"}


def _validar_dominio(serie, dominio, nombre):
    fuera = sorted(set(serie.astype(str)) - set(dominio))
    if fuera:
        raise ValueError(f"{nombre}: valores fuera de dominio {fuera}")


def arff_fase2(df_muestreado, ruta_arff, relacion="piloto_v4_contexto8", conjunto="contexto"):
    """Escribe ruta_arff con las caracteristicas del conjunto y class.
    conjunto="contexto": proto, service, conn_state, duration (contexto_8).
    conjunto="comportamiento": orig_bytes, resp_bytes, orig_pkts, resp_pkts
    (numericas; vacios de Zeek = 0). df_muestreado: salida de muestreo_1a1()
    (columnas de Zeek + "clase" con "legitimo"/"ataque"). Devuelve un resumen:
    filas totales, por clase y cuantas tenian "service" vacio/NaN (mapeado a
    "none", no "other"; 0 en comportamiento)."""
    if conjunto in CONJUNTOS_COMPORTAMIENTO:
        return _arff_comportamiento(df_muestreado, ruta_arff, relacion, CONJUNTOS_COMPORTAMIENTO[conjunto])
    if conjunto != "contexto":
        raise ValueError(f"conjunto desconocido: {conjunto}")
    df = df_muestreado[[*ATRIBUTOS_CONTEXTO_8, "clase"]].copy()

    vacio = df["service"].isna()
    service = df["service"].fillna("none").str.replace(",", "_")
    fuera = ~service.isin(DOMINIO_SERVICE)
    df["service"] = service.mask(fuera, "other")

    df["duration"] = df["duration"].fillna(0)
    df["class"] = df["clase"].map(MAPA_CLASE)
    df = df.drop(columns="clase")

    _validar_dominio(df["proto"], DOMINIO_PROTO, "proto")
    _validar_dominio(df["conn_state"], DOMINIO_CONN_STATE, "conn_state")
    _validar_dominio(df["class"], DOMINIO_CLASE, "class")
    if df.isna().any().any():
        raise ValueError("Quedan NaN en los datos (clase sin mapear o service/duration no cubiertos)")

    atributos = [
        ("proto", DOMINIO_PROTO),
        ("service", DOMINIO_SERVICE),
        ("conn_state", DOMINIO_CONN_STATE),
        ("duration", None),
        ("class", DOMINIO_CLASE),
    ]
    os.makedirs(os.path.dirname(ruta_arff) or ".", exist_ok=True)
    with open(ruta_arff, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"@relation {relacion}\n\n")
        for nombre, dominio in atributos:
            tipo = "numeric" if dominio is None else "{" + ",".join(dominio) + "}"
            f.write(f"@attribute {nombre} {tipo}\n")
        f.write("\n@data\n")
        df.to_csv(f, header=False, index=False, lineterminator="\n")

    return {"filas": len(df), "por_clase": df["class"].value_counts().to_dict(), "service_vacio": int(vacio.sum())}


def _arff_comportamiento(df_muestreado, ruta_arff, relacion, atributos):
    df = df_muestreado[[*atributos, "clase"]].copy()
    for c in atributos:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)
    df["class"] = df["clase"].map(MAPA_CLASE)
    df = df.drop(columns="clase")
    _validar_dominio(df["class"], DOMINIO_CLASE, "class")
    if df.isna().any().any():
        raise ValueError("Quedan NaN en los datos (clase sin mapear)")

    os.makedirs(os.path.dirname(ruta_arff) or ".", exist_ok=True)
    with open(ruta_arff, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"@relation {relacion}\n\n")
        for c in atributos:
            f.write(f"@attribute {c} numeric\n")
        f.write("@attribute class {" + ",".join(DOMINIO_CLASE) + "}\n")
        f.write("\n@data\n")
        df.to_csv(f, header=False, index=False, lineterminator="\n")

    return {"filas": len(df), "por_clase": df["class"].value_counts().to_dict(), "service_vacio": 0}
