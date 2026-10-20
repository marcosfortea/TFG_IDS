import os

import pandas as pd

from weka_schema import (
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

    df = df[["proto", "service", "conn_state", *ATRIBUTOS_NUMERICOS, "label"]].copy()
    df[ATRIBUTOS_NUMERICOS] = df[ATRIBUTOS_NUMERICOS].fillna(0)

    service = df["service"].fillna("none").str.replace(",", "_")
    fuera = ~service.isin(DOMINIO_SERVICE)
    print("Filas de service cambiadas a other:", int(fuera.sum()))
    df["service"] = service.mask(fuera, "other")

    _validar_dominio(df, "proto", DOMINIO_PROTO)
    _validar_dominio(df, "conn_state", DOMINIO_CONN_STATE)
    _validar_dominio(df, "label", DOMINIO_CLASE)

    if df.isna().any().any() or df.astype(str).eq("?").any().any():
        raise ValueError("Quedan NaN o ? en los datos")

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

    print("Instancias escritas por origen y clase:")
    print(pd.crosstab(origen, df["label"], margins=True))


if __name__ == "__main__":
    escribir_arff(
        ["data/labeled/ddos_ventana_labeled.csv", "data/labeled/benigno_1130_1330_labeled.csv"],
        "data/weka/ddos_full.arff",
        "ddos_full",
    )
