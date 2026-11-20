"""Analisis leave-one-execution-out (LOO) de Fase 2 para N = 1..15 y "full", con
los dos conjuntos de caracteristicas del prerregistro (docs/bitacora.md,
2026-11-09):

- comportamiento = orig_bytes, resp_bytes, orig_pkts, resp_pkts, del flujo
  truncado a N paquetes ("full": conn.log completo, sin truncar).
- contexto = proto, service, conn_state, duration con N = min(N, 3). Para N >= 3
  y "full" es el contexto de N = 3: se calcula una vez y se repiten las filas.

Muestreo 1:1 (muestreo_1a1, semilla 42). Prueba: muestra de la ejecucion dejada
fuera. Entrenamiento, segun el metodo:
- union (PRINCIPAL, el validado por el piloto): muestreo 1:1 de la union de las
  filas de las ejecuciones de entrenamiento.
- por_ejecucion (sensibilidad): muestreo 1:1 de cada ejecucion de entrenamiento y
  union de las muestras.

MCC desde la matriz de confusion con precision completa (0 si algun margen es 0).
El MCC que imprime Weka (3 decimales) solo se usa como comprobacion: si difiere
mas de 0,001, se aborta. Positivo = ataque. Clasificador por defecto: J48.

Reutiliza piloto_contexto_n (truncado, Zeek por ocurrencia, emparejamiento con la
clase del conn.log completo, llamada a Weka). Los conn.log truncados se reutilizan
si ya existen (data/zeek/{ejecucion}_n{n}_conn.log) y los resultados por conjunto
y N se guardan en results/def_loo/cache/: si el proceso se interrumpe, al
relanzarlo continua donde se quedo. Si cambia el codigo de muestreo o de
evaluacion, borrar esa cache.

Desde la raiz del repo:
  python -m src.validation.analisis_loo loo SALIDA.csv ejec [ejec ...]
        [--muestreo union|por_ejecucion] [--n N ...] [--clasificador j48|rf]
  python -m src.validation.analisis_loo definitivas
        (paso B del prerregistro sobre def_1..def_8; ver definitivas())"""
import argparse
import json
import math
import os
import time

import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import CLASE_ATAQUE, CLASE_LEGITIMO, label_fase2
from src.labeling.muestreo_1a1 import muestreo_1a1
from src.ml.arff_fase2 import ATRIBUTOS_COMPORTAMIENTO, ATRIBUTOS_CONTEXTO_8, arff_fase2
from src.validation.piloto_contexto_n import EJECUCIONES, SEMILLA, contexto_de_ejecucion, ejecutar_clasificador

CONJUNTOS = ("comportamiento", "contexto")
REJILLA_N = [*range(1, 16), "full"]
N_CONTEXTO = 3
METODOS = ("union", "por_ejecucion")
CLASIFICADORES = {
    "j48": ("weka.classifiers.trees.J48",),
    "rf": ("weka.classifiers.trees.RandomForest", "-S", "42"),
}
T_975 = {2: 4.302653, 3: 3.182446, 7: 2.364624}  # t(0,975; gl), gl = pliegues - 1; 7 = definitivas, 2 = pruebas con 3 ejecuciones
LIMITE_COMPORTAMIENTO = 0.90
LIMITE_CONTEXTO = 0.10
TOLERANCIA_WEKA = 0.001
COLUMNAS_LOO = ["conjunto", "N", "pliegue", "ejecucion_test", "TP", "FN", "FP", "TN", "TPR", "TNR", "MCC", "muestreo"]
COLUMNAS_USADAS = [*ATRIBUTOS_CONTEXTO_8, *ATRIBUTOS_COMPORTAMIENTO, "clase"]
DIR_DEF = "results/def_loo"
DIR_ARFF = "prueba_fase1/loeo_analisis"  # ARFF de train/test, sin git
DEFINITIVAS = [f"def_{k}" for k in range(1, 9)]


def fuente_n(conjunto, n):
    """N del conn.log (truncado, o "full") del que salen las caracteristicas."""
    if conjunto == "contexto":
        return N_CONTEXTO if n == "full" else min(n, N_CONTEXTO)
    return n


def cargar_datos(ejecuciones, fuentes):
    """{(ejecucion, nf): DataFrame con COLUMNAS_USADAS}: filas del conn.log truncado
    a nf paquetes ("full": el completo) con la clase de label_fase2."""
    datos = {}
    for e in ejecuciones:
        cfg = EJECUCIONES[e]
        referencia = label_fase2(read_conn_log(cfg["conn_log_ref"]),
                                 atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])
        for nf in fuentes:
            df = referencia if nf == "full" else contexto_de_ejecucion(e, nf, referencia, reutilizar=True)
            d = df[COLUMNAS_USADAS]
            datos[(e, nf)] = d[d["clase"].isin([CLASE_ATAQUE, CLASE_LEGITIMO])].copy()
    return datos


def mcc_de_matriz(tp, fn, fp, tn):
    """(TP*TN - FP*FN) / sqrt((TP+FP)(TP+FN)(TN+FP)(TN+FN)); 0 si algun margen es 0."""
    denominador = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return 0.0 if denominador == 0 else (tp * tn - fp * fn) / denominador


def evaluar_pliegue(metodo, conjunto, nf, k, fuera, ejecuciones, datos, muestras, clasificador):
    def muestra(e):
        if e not in muestras:
            muestras[e] = muestreo_1a1(datos[(e, nf)], semilla=SEMILLA)
        return muestras[e]

    prueba = muestra(fuera)
    otras = [e for e in ejecuciones if e != fuera]
    if metodo == "union":
        entrenamiento = muestreo_1a1(pd.concat([datos[(e, nf)] for e in otras]), semilla=SEMILLA)
    else:
        entrenamiento = pd.concat([muestra(e) for e in otras])

    base = f"{DIR_ARFF}/{clasificador}_{metodo}_{conjunto}_n{nf}"
    ruta_train, ruta_test = f"{base}_train_sin_{fuera}.arff", f"{base}_test_{fuera}.arff"
    arff_fase2(entrenamiento, ruta_train, relacion=f"{conjunto}_n{nf}_sin_{fuera}", conjunto=conjunto)
    arff_fase2(prueba, ruta_test, relacion=f"{conjunto}_n{nf}_{fuera}", conjunto=conjunto)
    r = ejecutar_clasificador(ruta_train, ruta_test, CLASIFICADORES[clasificador])

    tp, fn, fp, tn = r["tp"], r["fn"], r["fp"], r["tn"]
    mcc = mcc_de_matriz(tp, fn, fp, tn)
    indefinido = 0 in (tp + fp, tp + fn, tn + fp, tn + fn)
    if math.isnan(r["mcc"]) != indefinido or (not indefinido and abs(r["mcc"] - mcc) > TOLERANCIA_WEKA):
        raise RuntimeError(f"{metodo} {conjunto} N={nf} fuera={fuera}: MCC de Weka {r['mcc']} "
                           f"!= MCC de la matriz {mcc} (TP={tp} FN={fn} FP={fp} TN={tn})")
    return {"pliegue": k, "ejecucion_test": fuera, "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "tpr": r["tpr"], "tnr": r["tnr"], "mcc": mcc, "indefinido": indefinido,
            "dif_weka": 0.0 if indefinido else abs(r["mcc"] - mcc),
            "n_train": len(entrenamiento), "n_test": len(prueba)}


def ejecutar_loo(salida, ejecuciones, metodo="union", rejilla=REJILLA_N, clasificador="j48"):
    """Escribe salida (formato COLUMNAS_LOO). Devuelve (DataFrame de resultados,
    DataFrame de tamanos muestreo,conjunto,N,pliegue,n_train,n_test)."""
    inicio = time.perf_counter()
    dir_cache = f"{DIR_DEF}/cache/{clasificador}_{metodo}_{'-'.join(ejecuciones)}"
    os.makedirs(dir_cache, exist_ok=True)
    fuentes = sorted({fuente_n(c, n) for c in CONJUNTOS for n in rejilla}, key=lambda x: (x == "full", x))
    datos = cargar_datos(ejecuciones, fuentes)
    muestras = {nf: {} for nf in fuentes}

    resultados = {}
    for conjunto in CONJUNTOS:
        for n in rejilla:
            nf = fuente_n(conjunto, n)
            if (conjunto, nf) in resultados:
                continue
            ruta = f"{dir_cache}/{conjunto}_n{nf}.json"
            if os.path.exists(ruta):
                resultados[(conjunto, nf)] = json.load(open(ruta, encoding="utf-8"))
                print(f"  {metodo} {conjunto} N={nf}: (cache)")
                continue
            filas = [evaluar_pliegue(metodo, conjunto, nf, k, fuera, ejecuciones, datos, muestras[nf], clasificador)
                     for k, fuera in enumerate(ejecuciones, start=1)]
            json.dump(filas, open(ruta, "w", encoding="utf-8"))
            resultados[(conjunto, nf)] = filas
            print(f"  {metodo} {conjunto} N={nf}: MCC {[round(f['mcc'], 3) for f in filas]}")

    filas, tamanos = [], []
    for conjunto in CONJUNTOS:
        for n in rejilla:
            for f in resultados[(conjunto, fuente_n(conjunto, n))]:
                filas.append({"conjunto": conjunto, "N": n, "pliegue": f["pliegue"], "ejecucion_test": f["ejecucion_test"],
                              "TP": f["tp"], "FN": f["fn"], "FP": f["fp"], "TN": f["tn"],
                              "TPR": repr(f["tpr"]), "TNR": repr(f["tnr"]), "MCC": repr(f["mcc"]), "muestreo": metodo})
                tamanos.append({"muestreo": metodo, "conjunto": conjunto, "N": n, "pliegue": f["pliegue"],
                                "n_train": f["n_train"], "n_test": f["n_test"]})
    os.makedirs(os.path.dirname(salida) or ".", exist_ok=True)
    df = pd.DataFrame(filas, columns=COLUMNAS_LOO)
    df.to_csv(salida, index=False, lineterminator="\n")

    print(f"\n{len(df)} filas en {salida} ({metodo}, {clasificador}).")
    dif_max = max(f["dif_weka"] for fs in resultados.values() for f in fs)
    print(f"Diferencia maxima |MCC Weka - MCC matriz|: {dif_max:.5f} (limite {TOLERANCIA_WEKA})")
    print("Pliegues con MCC no definido (=0) por conjunto y N:")
    for conjunto in CONJUNTOS:
        cuentas = {n: sum(f["indefinido"] for f in resultados[(conjunto, fuente_n(conjunto, n))]) for n in rejilla}
        print(f"  {conjunto}: " + ", ".join(f"N={n}:{c}" for n, c in cuentas.items()))
    print(f"Tiempo: {round(time.perf_counter() - inicio, 1)} s")
    return df, pd.DataFrame(tamanos)


def filas_ic(loo, tamanos, metodo, ic):
    """Filas muestreo,ic,conjunto,N,n_pliegues,media,sd,n2_n1_medio,ic95_inf,ic95_sup.
    ic = "t7": media +- t*sd/sqrt(k); ic = "bf": media +- t*sd*sqrt(1/k + n2/n1)
    con n2/n1 = instancias de prueba / de entrenamiento, media de los pliegues."""
    filas = []
    for conjunto in CONJUNTOS:
        for n in REJILLA_N:
            mcc = loo[(loo["conjunto"] == conjunto) & (loo["N"].astype(str) == str(n))]["MCC"].astype(float)
            tam = tamanos[(tamanos["conjunto"] == conjunto) & (tamanos["N"].astype(str) == str(n))]
            k = len(mcc)
            if k - 1 not in T_975:
                raise ValueError(f"sin t(0,975; {k - 1}) para {k} pliegues")
            media, sd = float(mcc.mean()), float(mcc.std(ddof=1))
            n2_n1 = float((tam["n_test"] / tam["n_train"]).mean())
            semiancho = T_975[k - 1] * sd * math.sqrt(1 / k + (n2_n1 if ic == "bf" else 0))
            filas.append({"muestreo": metodo, "ic": ic, "conjunto": conjunto, "N": n, "n_pliegues": k,
                          "media": repr(media), "sd": repr(sd), "n2_n1_medio": repr(n2_n1),
                          "ic95_inf": repr(media - semiancho), "ic95_sup": repr(media + semiancho)})
    return filas


def calcular_nstar(ic_df):
    """(tabla, N*) para un subconjunto de def_ic95 (una variante). tabla = lista de
    (N, inf_comportamiento, sup_contexto, cumple_comportamiento, cumple_contexto, cumple).
    N* = menor N que cumple y tal que cumplen todos los mayores de la rejilla (None si no hay)."""
    ic_df = ic_df.assign(N=ic_df["N"].astype(str)).set_index(["conjunto", "N"])
    tabla = []
    for n in REJILLA_N:
        inf = float(ic_df.loc[("comportamiento", str(n)), "ic95_inf"])
        sup = float(ic_df.loc[("contexto", str(n)), "ic95_sup"])
        c1, c2 = inf >= LIMITE_COMPORTAMIENTO, sup < LIMITE_CONTEXTO
        tabla.append((n, inf, sup, c1, c2, c1 and c2))
    nstar = None
    for fila in reversed(tabla):
        if not fila[5]:
            break
        nstar = fila[0]
    return tabla, nstar


VARIANTES = {  # nombre: (muestreo, ic)
    "a_union_t7": ("union", "t7"),
    "b_union_bf": ("union", "bf"),
    "c_por_ejecucion_t7": ("por_ejecucion", "t7"),
}


def definitivas():
    """Paso B del prerregistro sobre def_1..def_8 (J48, y RF solo en el N* de (a))."""
    inicio = time.perf_counter()
    tiempos = {}
    salidas = {}
    for metodo, nombre in (("union", "def_loo_j48.csv"), ("por_ejecucion", "def_loo_j48_por_ejecucion.csv")):
        t0 = time.perf_counter()
        salidas[metodo] = ejecutar_loo(f"{DIR_DEF}/{nombre}", DEFINITIVAS, metodo)
        tiempos[metodo] = round(time.perf_counter() - t0, 1)

    tamanos = pd.concat([salidas[m][1] for m in METODOS], ignore_index=True)
    tamanos.to_csv(f"{DIR_DEF}/def_loo_tamanos.csv", index=False, lineterminator="\n")

    filas = []
    for nombre, (metodo, ic) in VARIANTES.items():
        loo, tam = salidas[metodo]
        filas += filas_ic(loo, tam[tam["muestreo"] == metodo], metodo, ic)
    ic_df = pd.DataFrame(filas)
    ic_df.to_csv(f"{DIR_DEF}/def_ic95.csv", index=False, lineterminator="\n")

    filas_n, nstars = [], {}
    for nombre, (metodo, ic) in VARIANTES.items():
        tabla, nstar = calcular_nstar(ic_df[(ic_df["muestreo"] == metodo) & (ic_df["ic"] == ic)])
        nstars[nombre] = nstar
        for n, inf, sup, c1, c2, c in tabla:
            filas_n.append({"variante": nombre, "nstar": "no definido" if nstar is None else nstar, "N": n,
                            "ic95_inf_comportamiento": repr(inf), "ic95_sup_contexto": repr(sup),
                            "cumple_comportamiento": c1, "cumple_contexto": c2, "cumple_ambos": c})
        print(f"\n{nombre}: N* = {'no definido' if nstar is None else nstar}")
        if nstar is None:
            print("  condicion que falla en el ultimo N de la rejilla (full): "
                  f"comportamiento {'ok' if tabla[-1][3] else 'FALLA'}, contexto {'ok' if tabla[-1][4] else 'FALLA'}")
    pd.DataFrame(filas_n).to_csv(f"{DIR_DEF}/def_nstar.csv", index=False, lineterminator="\n")

    if nstars["a_union_t7"] is None:
        print("\nN* de (a) no definido: no se ejecuta RF.")
    else:
        t0 = time.perf_counter()
        ejecutar_loo(f"{DIR_DEF}/def_loo_rf_nstar.csv", DEFINITIVAS, "union", [nstars["a_union_t7"]], "rf")
        tiempos["rf"] = round(time.perf_counter() - t0, 1)
    tiempos["total"] = round(time.perf_counter() - inicio, 1)
    print(f"\nTiempos (s): {tiempos}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="orden", required=True)
    p = sub.add_parser("loo")
    p.add_argument("salida")
    p.add_argument("ejecuciones", nargs="+", choices=sorted(EJECUCIONES))
    p.add_argument("--muestreo", choices=METODOS, default="union")
    p.add_argument("--n", nargs="+", help="restringe la rejilla (enteros o full)")
    p.add_argument("--clasificador", choices=sorted(CLASIFICADORES), default="j48")
    sub.add_parser("definitivas")
    a = ap.parse_args()

    if a.orden == "loo":
        rejilla = REJILLA_N if not a.n else [int(x) if x != "full" else x for x in a.n]
        ejecutar_loo(a.salida, a.ejecuciones, a.muestreo, rejilla, a.clasificador)
    else:
        definitivas()
