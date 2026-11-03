"""Analisis del barrido (secciones 6 y 7 de la especificacion).

6. A partir de results/barrido/metricas_{clf}.csv (cualquier clasificador):
   a) media y desviacion tipica muestral (ddof=1) de precision, recall y F1
      por n y clase -> resumen_f1_{clf}.csv;
   b) aviso si el F1 medio del ataque con "full" es menor que F1_MINIMO_REFERENCIA;
   c) N* sobre la media y d) N* por semilla, para cada p de UMBRALES_P;
   e) principal: CRITERIO_PRINCIPAL con UMBRAL_PRINCIPAL;
   f) n_minimo_{clf}.csv y n_minimo_{clf}.txt.
7. A partir de los CSV de clave (no depende del clasificador):
   a) duration por n y clase (mediana, p90, maximo, sin filas NONE) y
      porcentaje de conexiones completas -> duracion.csv;
   b) recuento y porcentaje de conn_state por n y clase -> conn_state.csv.

N*_p es el menor n de la rejilla tal que F1(n') >= p * F1(full) para todo
n' >= n de la rejilla; si ninguno lo cumple, "full". Se compara con los F1
calculados desde los recuentos, sin redondear.

Uso desde la raiz del repo: python -m src.ml.analisis_barrido <clf>"""
import os
import sys
from collections import Counter

import numpy as np
import pandas as pd

from src.ml.config_barrido import (
    CRITERIO_PRINCIPAL, F1_MINIMO_REFERENCIA, REFERENCIAS, REJILLA_N, UMBRAL_PRINCIPAL, UMBRALES_P,
    VARIANTE_PRINCIPAL, VARIANTES,
)
from src.ml.weka_schema import DOMINIO_CLASE

DIR = "results/barrido"
CLASE_ATAQUE = DOMINIO_CLASE[1]  # "DDoS"
METRICAS = ["precision", "recall", "f1"]


# --------------------------------------------------------------------------
# N*
# --------------------------------------------------------------------------

def n_minimo(f1_por_n, f1_full, p, rejilla=REJILLA_N):
    """Menor n de la rejilla con F1(n') >= p * F1(full) para todo n' >= n; si
    ninguno lo cumple, "full"."""
    faltan = [n for n in rejilla if n not in f1_por_n]
    if faltan:
        raise ValueError(f"faltan valores de F1 para n = {faltan}")
    umbral = p * f1_full
    candidato = "full"
    for n in sorted(rejilla, reverse=True):  # de mayor a menor: mientras se cumpla, baja
        if f1_por_n[n] >= umbral:
            candidato = n
        else:
            break
    return candidato


def _orden(n):
    return float("inf") if n == "full" else n


def distribucion(valores):
    """Recuento de cada N*, minimo, maximo y moda (empate: el menor)."""
    c = Counter(valores)
    moda = sorted(c.items(), key=lambda kv: (-kv[1], _orden(kv[0])))[0][0]
    return {
        "recuento": dict(sorted(c.items(), key=lambda kv: _orden(kv[0]))),
        "minimo": min(valores, key=_orden),
        "maximo": max(valores, key=_orden),
        "moda": moda,
    }


def n_minimo_media(resumen, p, clase=CLASE_ATAQUE, rejilla=REJILLA_N):
    r = resumen[resumen["clase"] == clase].set_index("n")["f1_media"]
    return n_minimo({n: r[n] for n in rejilla}, r["full"], p, rejilla)


def n_minimo_por_semilla(metricas, p, clase=CLASE_ATAQUE, rejilla=REJILLA_N):
    """{seed: N*} con el F1(n', seed) y el F1(full, seed) de cada semilla."""
    m = metricas[metricas["clase"] == clase]
    resultado = {}
    for seed, g in m.groupby("seed"):
        f1 = g.set_index("n")["f1"]
        resultado[int(seed)] = n_minimo({n: f1[n] for n in rejilla}, f1["full"], p, rejilla)
    return resultado


# --------------------------------------------------------------------------
# Seccion 6
# --------------------------------------------------------------------------

def leer_metricas(ruta):
    m = pd.read_csv(ruta)
    m["n"] = m["n"].map(lambda x: "full" if str(x) == "full" else int(x))
    return m


def resumir(metricas):
    """Media y desviacion tipica muestral (ddof=1) por n y clase."""
    g = metricas.groupby(["clf", "n", "clase"], sort=False)
    resumen = g.size().rename("semillas").to_frame()
    for metrica in METRICAS:
        resumen[f"{metrica}_media"] = g[metrica].mean()
        resumen[f"{metrica}_desv"] = g[metrica].std(ddof=1)
    resumen = resumen.reset_index()
    resumen["_orden"] = resumen["n"].map(_orden)
    return resumen.sort_values(["_orden", "clase"]).drop(columns="_orden").reset_index(drop=True)


def analizar(clf, dir_salida=DIR):
    metricas = leer_metricas(f"{dir_salida}/metricas_{clf}.csv")
    resumen = resumir(metricas)
    resumen.to_csv(f"{dir_salida}/resumen_f1_{clf}.csv", index=False, lineterminator="\n")

    f1_full = resumen[(resumen["clase"] == CLASE_ATAQUE) & (resumen["n"] == "full")]["f1_media"].iloc[0]
    referencia_valida = f1_full >= F1_MINIMO_REFERENCIA

    filas = []
    for p in UMBRALES_P:
        n_media = n_minimo_media(resumen, p)
        por_semilla = n_minimo_por_semilla(metricas, p)
        d = distribucion(list(por_semilla.values()))
        filas.append({
            "clf": clf, "clase": CLASE_ATAQUE, "p": p, "f1_full_media": f1_full,
            "n_min_media": n_media,
            "n_min_semillas": ";".join(f"{k}:{v}" for k, v in d["recuento"].items()),
            "n_min_semilla_minimo": d["minimo"], "n_min_semilla_maximo": d["maximo"], "n_min_semilla_moda": d["moda"],
            "principal": ("media" if CRITERIO_PRINCIPAL == "media" else "por_semilla") if p == UMBRAL_PRINCIPAL else "",
            "referencia_valida": referencia_valida,
            "_por_semilla": por_semilla,
        })
    tabla = pd.DataFrame(filas)
    tabla.drop(columns="_por_semilla").to_csv(f"{dir_salida}/n_minimo_{clf}.csv", index=False, lineterminator="\n")

    with open(f"{dir_salida}/n_minimo_{clf}.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"N minimo ({clf}, clase {CLASE_ATAQUE}); semillas: {sorted(metricas['seed'].unique().tolist())}\n")
        f.write(f"F1 medio con flujo completo: {f1_full:.6f} (minimo exigido {F1_MINIMO_REFERENCIA})\n")
        if not referencia_valida:
            f.write("AVISO: el F1 medio con flujo completo no alcanza el minimo; N* no se reporta como resultado principal.\n")
        f.write(f"Criterio principal: {CRITERIO_PRINCIPAL} con p = {UMBRAL_PRINCIPAL}; el otro es medida de estabilidad.\n\n")
        f.write("p     | N* (media) | N* por semilla: distribucion            | min | max | moda | principal\n")
        f.write("------|------------|-----------------------------------------|-----|-----|------|----------\n")
        for fila in filas:
            principal = f"{fila['principal']}" if fila["principal"] else ""
            f.write(f"{fila['p']:<5} | {str(fila['n_min_media']):<10} | {fila['n_min_semillas']:<39} | "
                    f"{str(fila['n_min_semilla_minimo']):<3} | {str(fila['n_min_semilla_maximo']):<3} | "
                    f"{str(fila['n_min_semilla_moda']):<4} | {principal}\n")
        f.write("\nN* de cada semilla:\n")
        for fila in filas:
            f.write(f"  p = {fila['p']}: " + ", ".join(f"s{s}={v}" for s, v in sorted(fila["_por_semilla"].items())) + "\n")
    return resumen, tabla


# --------------------------------------------------------------------------
# Seccion 7
# --------------------------------------------------------------------------

def _claves(rejilla, dir_weka):
    for n in [*rejilla, "full"]:
        nombre = "full" if n == "full" else f"n{n}"
        yield n, pd.read_csv(f"{dir_weka}/ddos_{nombre}_clave.csv", dtype={"conn_state": str})


def duracion_y_estado(rejilla=REJILLA_N, dir_weka="data/weka", dir_salida=DIR):
    filas_dur, filas_estado = [], []
    for n, clave in _claves(rejilla, dir_weka):
        for clase, g in clave.groupby("label", sort=True):
            none = g["emparejamiento"] == "none"
            d = g.loc[~none, "duration"].astype(float)
            filas_dur.append({
                "n": n, "clase": clase, "conexiones": len(g), "filas_none": int(none.sum()),
                "mediana_s": float(np.median(d)) if len(d) else np.nan,
                "p90_s": float(np.percentile(d, 90)) if len(d) else np.nan,
                "max_s": float(d.max()) if len(d) else np.nan,
                "pct_completas": 100 * g["completa"].astype(str).str.lower().eq("true").mean(),
            })
            for estado, c in g["conn_state"].value_counts().sort_index().items():
                filas_estado.append({"n": n, "clase": clase, "conn_state": estado, "recuento": int(c),
                                     "porcentaje": 100 * c / len(g)})
    pd.DataFrame(filas_dur).to_csv(f"{dir_salida}/duracion.csv", index=False, lineterminator="\n")
    pd.DataFrame(filas_estado).to_csv(f"{dir_salida}/conn_state.csv", index=False, lineterminator="\n")
    return pd.DataFrame(filas_dur), pd.DataFrame(filas_estado)


def resumir_referencias(dir_salida=DIR):
    """Filas de referencia (ZeroR, OneR): media y desviacion por n y clase,
    sin N*. Escribe resumen_f1_{ref}.csv y devuelve la tabla conjunta."""
    partes = []
    for ref in REFERENCIAS:
        ruta = f"{dir_salida}/metricas_{ref}.csv"
        if os.path.exists(ruta):
            resumen = resumir(leer_metricas(ruta))
            resumen.to_csv(f"{dir_salida}/resumen_f1_{ref}.csv", index=False, lineterminator="\n")
            partes.append(resumen)
    return pd.concat(partes, ignore_index=True) if partes else pd.DataFrame()


if __name__ == "__main__":
    # python -m src.ml.analisis_barrido <clf> [--variante sin_ipbytes|exploratoria_10car]
    # python -m src.ml.analisis_barrido --referencias [--variante ...]   (solo ZeroR/OneR, sin N*)
    variante = sys.argv[sys.argv.index("--variante") + 1] if "--variante" in sys.argv else VARIANTE_PRINCIPAL
    dir_salida = VARIANTES[variante]["dir_resultados"]
    if "--referencias" in sys.argv:
        tabla = resumir_referencias(dir_salida)
        print(f"Referencias ({variante}, sin N*):")
        print(tabla[["clf", "n", "clase", "semillas", "f1_media", "f1_desv"]].to_string(index=False))
        sys.exit(0)
    clf = sys.argv[1]
    os.makedirs(dir_salida, exist_ok=True)
    resumen, tabla = analizar(clf, dir_salida)
    print(f"Variante {variante} ({dir_salida})")
    print(open(f"{dir_salida}/n_minimo_{clf}.txt", encoding="utf-8").read())
    duracion_y_estado(dir_salida=dir_salida)
    print(f"Escritos en {dir_salida}: resumen_f1_{clf}.csv, n_minimo_{clf}.csv/.txt, duracion.csv, conn_state.csv")
