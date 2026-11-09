"""EXPLORATORIO POSTERIOR A LOS RESULTADOS (ver docs/bitacora.md, 2026-11-09).
Lectura descriptiva del J48 del analisis definitivo. Solo lectura: no cambia N*,
rejilla, atributos ni umbrales, y no relanza el analisis. Reentrena J48 (por defecto,
metodo union, 1:1, semilla 42) sobre los ARFF de la cache (prueba_fase1/loeo_analisis/)
solo para ver los arboles, y comprueba que la matriz de confusion de cada pliegue
coincide con la de results/def_loo/def_loo_j48.csv; si no coincide, aborta.

a) arbol J48 de comportamiento en N=4 por pliegue: atributo raiz, umbral, hojas.
b) distribucion del/los atributo(s) raiz de (a) en N=4 por clase (8 ejecuciones juntas).
c) lo mismo que (a) para comportamiento en N=3.
d) http.log de una ejecucion (flujo completo, ya existente): metodo, User-Agent,
   response_body_len, longitud de la peticion, por papel.
e) contexto N=3 (union): ejecucion de test, nodo atacante, semilla y MCC por pliegue.

Desde la raiz del repo:  python results/def_loo/exploratorio/exploratorio_j48.py"""
import os
import re
import subprocess
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.getcwd())
from src.ml.barrido_weka import WEKA_JAR  # noqa: E402
from src.validation.analisis_loo import DEFINITIVAS, DIR_ARFF, cargar_datos  # noqa: E402
from src.validation.piloto_contexto_n import parsear_salida_weka  # noqa: E402

SALIDA = "results/def_loo/exploratorio"
ATRIBUTOS = ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"]
NODO_ATACANTE = {1: "W1", 2: "W2", 3: "W2", 4: "W1", 5: "W1", 6: "W2", 7: "W2", 8: "W1"}  # prerregistro 08/11
EJECUCION_HTTP = "def_1"
informe = []


def decir(texto=""):
    print(texto)
    informe.append(texto)


def arbol_y_matriz(conjunto, n, fuera):
    base = f"{DIR_ARFF}/j48_union_{conjunto}_n{n}"
    r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR,
                        "weka.classifiers.trees.J48", "-t", f"{base}_train_sin_{fuera}.arff",
                        "-T", f"{base}_test_{fuera}.arff"], capture_output=True, text=True)
    m = parsear_salida_weka(r.stdout, r.stderr)
    arbol = r.stdout.split("J48 pruned tree", 1)[1].split("Time taken to build model", 1)[0].strip()
    hojas = int(re.search(r"Number of Leaves\s*:\s*(\d+)", arbol).group(1))
    return arbol, hojas, m


def raiz(arbol):
    """(atributo, umbral) de la primera division (lineas de nivel 0); (None, None) si es una sola hoja."""
    for linea in arbol.splitlines()[2:]:
        m = re.match(r"^(\w+) (<=|>|=) (\S+?)(:|$)", linea)
        if m:
            return m.group(1), m.group(3)
    return None, None


def referencia_loo():
    ref = pd.read_csv("results/def_loo/def_loo_j48.csv", dtype={"N": str})
    return ref.set_index(["conjunto", "N", "ejecucion_test"])


def arboles_por_pliegue(conjunto, n, ref):
    filas = []
    os.makedirs(f"{SALIDA}/arboles", exist_ok=True)
    for fuera in DEFINITIVAS:
        arbol, hojas, m = arbol_y_matriz(conjunto, n, fuera)
        esperado = ref.loc[(conjunto, str(n), fuera)]
        if (m["tp"], m["fn"], m["fp"], m["tn"]) != (esperado["TP"], esperado["FN"], esperado["FP"], esperado["TN"]):
            raise RuntimeError(f"{conjunto} N={n} {fuera}: la matriz reentrenada {(m['tp'], m['fn'], m['fp'], m['tn'])} "
                               f"no coincide con def_loo_j48.csv {tuple(esperado[['TP', 'FN', 'FP', 'TN']])}")
        open(f"{SALIDA}/arboles/{conjunto}_n{n}_{fuera}.txt", "w", encoding="utf-8").write(arbol + "\n")
        atributo, umbral = raiz(arbol)
        filas.append({"pliegue": fuera, "atributo_raiz": atributo, "umbral": umbral, "hojas": hojas,
                      "TP": m["tp"], "FN": m["fn"], "FP": m["fp"], "TN": m["tn"]})
    df = pd.DataFrame(filas)
    df.to_csv(f"{SALIDA}/arboles_{conjunto}_n{n}.csv", index=False, lineterminator="\n")
    return df


def distribucion(datos, n, atributo, umbral=None):
    ataque = pd.concat([datos[(e, n)] for e in DEFINITIVAS])
    por_clase = {c: pd.to_numeric(ataque[ataque["clase"] == c][atributo], errors="coerce").fillna(0)
                 for c in ("ataque", "legitimo")}
    filas = []
    for c, v in por_clase.items():
        filas.append({"clase": c, "n_conexiones": len(v), "min": v.min(), "p1": v.quantile(0.01), "p50": v.quantile(0.5),
                      "p99": v.quantile(0.99), "max": v.max()})
    df = pd.DataFrame(filas)
    lo, hi = max(df["min"]), min(df["max"])
    if lo > hi:
        solape = "los rangos [min, max] NO se solapan"
    else:
        dentro = {c: int(((v >= lo) & (v <= hi)).sum()) for c, v in por_clase.items()}
        solape = (f"los rangos se solapan en [{lo:g}, {hi:g}]: ataque {dentro['ataque']} de {len(por_clase['ataque'])}, "
                  f"legitimo {dentro['legitimo']} de {len(por_clase['legitimo'])} conexiones caen en el solape")
    if umbral is not None:
        lado = {c: (int((v <= umbral).sum()), int((v > umbral).sum()), int((v == 0).sum())) for c, v in por_clase.items()}
        solape += (f"; con el umbral {umbral:g}: ataque <= {lado['ataque'][0]}, > {lado['ataque'][1]} "
                   f"(de ellas con valor 0: {lado['ataque'][2]}); legitimo <= {lado['legitimo'][0]}, > {lado['legitimo'][1]}")
    return df, solape, por_clase


def leer_zeek(ruta):
    with open(ruta, encoding="utf-8") as f:
        lineas = f.read().splitlines()
    columnas = next(l for l in lineas if l.startswith("#fields")).split("\t")[1:]
    filas = [l.split("\t") for l in lineas if not l.startswith("#")]
    return pd.DataFrame(filas, columns=columnas).replace({"-": np.nan, "(empty)": np.nan})


def resumen_http(ejecucion):
    from src.validation.piloto_contexto_n import EJECUCIONES
    cfg = EJECUCIONES[ejecucion]
    ruta = cfg["conn_log_ref"].replace("conn.log", "http.log")
    if not os.path.exists(ruta):
        decir(f"d) no existe {ruta}")
        return
    http = leer_zeek(ruta)
    http["uri_len"] = http["uri"].fillna("").str.len()
    for col in ("request_body_len", "response_body_len"):
        http[col] = pd.to_numeric(http[col], errors="coerce")
    decir(f"d) {ejecucion} ({ruta}), {len(http)} peticiones HTTP; atacante {cfg['atacante_ip']}, legitimo {cfg['legitimo_ip']}")
    for rol, ip in (("atacante", cfg["atacante_ip"]), ("legitimo", cfg["legitimo_ip"])):
        h = http[http["id.orig_h"] == ip]
        decir(f"   {rol} ({ip}): {len(h)} peticiones")
        decir(f"     metodo: {h['method'].value_counts(dropna=False).to_dict()}")
        ua = h["user_agent"].value_counts(dropna=False)
        decir(f"     User-Agent: {ua.size} distintos; mas frecuentes: " +
              "; ".join(f"{str(k)[:70]!r} x{v}" for k, v in ua.head(3).items()))
        for col in ("response_body_len", "request_body_len", "uri_len"):
            v = h[col]
            top = v.value_counts().head(3).to_dict()
            decir(f"     {col}: min {v.min():g}, mediana {v.median():g}, max {v.max():g}; valores mas frecuentes {top}")
        decir(f"     status_code: {h['status_code'].value_counts(dropna=False).head(4).to_dict()}; "
              f"uri mas frecuentes: {h['uri'].value_counts().head(3).to_dict()}")


def main():
    os.makedirs(SALIDA, exist_ok=True)
    ref = referencia_loo()

    decir("EXPLORATORIO POSTERIOR A LOS RESULTADOS (J48, metodo union, 1:1, semilla 42; cache de ARFF)")
    decir()
    decir("a) comportamiento, N=4: arbol J48 por pliegue (matriz reentrenada = def_loo_j48.csv en los 8)")
    a = arboles_por_pliegue("comportamiento", 4, ref)
    decir(a.to_string(index=False))
    decir()
    decir("c) comportamiento, N=3: arbol J48 por pliegue (matriz reentrenada = def_loo_j48.csv en los 8)")
    c = arboles_por_pliegue("comportamiento", 3, ref)
    decir(c.to_string(index=False))
    decir()

    datos = cargar_datos(DEFINITIVAS, [3, 4])
    decir("b) distribucion en N=4 de los atributos raiz de (a), 8 ejecuciones juntas, todas las conexiones "
          "ataque/legitimo (sin muestrear)")
    for atributo in sorted(set(a["atributo_raiz"].dropna())):
        umbral = float(a[a["atributo_raiz"] == atributo]["umbral"].mode()[0])
        df, solape, _ = distribucion(datos, 4, atributo, umbral)
        decir(f"   atributo {atributo}:")
        decir("   " + df.to_string(index=False).replace("\n", "\n   "))
        decir(f"   {solape}")
        df.to_csv(f"{SALIDA}/distribucion_n4_{atributo}.csv", index=False, lineterminator="\n")
    decir()
    decir("c') mismo recuento a cada lado del umbral para el atributo raiz de (c), N=3 (sin muestrear)")
    for atributo in sorted(set(c["atributo_raiz"].dropna())):
        umbral = float(c[c["atributo_raiz"] == atributo]["umbral"].mode()[0])
        df, solape, _ = distribucion(datos, 3, atributo, umbral)
        decir(f"   atributo {atributo}:")
        decir("   " + df.to_string(index=False).replace("\n", "\n   "))
        decir(f"   {solape}")
    decir()
    resumen_http(EJECUCION_HTTP)
    decir()

    decir("e) contexto, N=3 (union): MCC por pliegue")
    e = ref.sort_index().loc[("contexto", "3")].reset_index()[["ejecucion_test", "MCC"]]
    e["nodo_atacante"] = [NODO_ATACANTE[int(x.split("_")[1])] for x in e["ejecucion_test"]]
    e["semilla"] = [2000 + int(x.split("_")[1]) for x in e["ejecucion_test"]]
    e = e[["ejecucion_test", "nodo_atacante", "semilla", "MCC"]]
    decir(e.to_string(index=False))
    e.to_csv(f"{SALIDA}/contexto_n3_por_pliegue.csv", index=False, lineterminator="\n")

    open(f"{SALIDA}/exploratorio_resultados.txt", "w", encoding="utf-8", newline="\n").write("\n".join(informe) + "\n")


if __name__ == "__main__":
    main()
