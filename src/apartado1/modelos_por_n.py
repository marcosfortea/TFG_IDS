"""Apartado 1, c): modelos por N con el Experimenter de Weka (validacion cruzada
10x10) y criterio prerregistrado de N*.

- J48 por defecto sobre comportamiento, contexto_8, contexto_10, todo_8 y todo_10.
- Referencias en cada N: ZeroR y DecisionStump (sobre todo_10) y la regla fija
  "proto = tcp -> DDoS", calculada directamente sobre los datos.
- Metricas calculadas desde los recuentos por pliegue, con DDoS como positiva
  (-C 2 en ClassifierSplitEvaluator). Matriz: suma de los 10 pliegues del run 1.
- Comprobacion: F1 medio de DDoS con J48 + todo_8 frente a results/barrido_sin_ipbytes.

Salidas crudas en results/apartado1/experimenter/. Reanudable: un CSV crudo con
100 pliegues correctos no se repite.

Uso desde la raiz del repo: python -m src.apartado1.modelos_por_n [--solo-analisis]"""
import os
import subprocess
import sys
import time

import numpy as np
import pandas as pd

from src.apartado1.metricas import ic_corregido, n_estrella, por_recuentos
from src.ml.barrido_weka import WEKA_JAR
from src.ml.config_barrido import (
    CONJUNTO_COMPORTAMIENTO, CONJUNTO_CONTEXTO_N, CONJUNTO_CONTEXTO_SECUNDARIO, CONJUNTOS, INDICE_CLASE_DDOS,
    MCC_CONTEXTO_MAX, PLIEGUES, REJILLA_N, RUNS, TAU,
)
from src.ml.variantes import TOTALES_ESPERADOS, leer_arff

DIR = "results/apartado1"
DIR_CRUDO = f"{DIR}/experimenter"
RECUENTOS = {"tp": "Num_true_positives", "fp": "Num_false_positives", "tn": "Num_true_negatives", "fn": "Num_false_negatives"}
J48 = "weka.classifiers.trees.J48"
CASOS = [
    *[(c, "j48", J48) for c in CONJUNTOS],
    ("todo_10", "zeror", "weka.classifiers.rules.ZeroR"),
    ("todo_10", "decisionstump", "weka.classifiers.trees.DecisionStump"),
]
VALORES_N = [*REJILLA_N, "full"]


def nombre_n(n):
    return "full" if n == "full" else f"n{n}"


def ruta_arff(conjunto, n):
    return f"{CONJUNTOS[conjunto]['dir_arff']}/ddos_{nombre_n(n)}.arff"


def ruta_cruda(conjunto, clf, n):
    return f"{DIR_CRUDO}/{conjunto}_{nombre_n(n)}_{clf}.csv"


def comando(arff, salida, clase):
    # --add-opens: con Java 17, sin el Weka no puede cargar su libreria MTJ y el
    # Experimenter falla (ClassNotFoundException: no.uib.cipr.matrix.Matrix).
    return ["java", "--add-opens", "java.base/java.lang=ALL-UNNAMED", "-Duser.language=en", "-Duser.country=US",
            "-Xmx4g", "-cp", WEKA_JAR, "weka.experiment.Experiment", "-r", "-T", arff,
            "-L", str(RUNS[0]), "-U", str(RUNS[-1]),
            "-D", f"weka.experiment.CSVResultListener -O {salida}",
            "-P", "weka.experiment.CrossValidationResultProducer",
            "--", "-X", str(PLIEGUES), "-W", "weka.experiment.ClassifierSplitEvaluator",
            "--", "-C", str(INDICE_CLASE_DDOS), "-W", clase]


def leer_crudo(ruta):
    """Recuentos por pliegue; ValueError si la salida no es correcta."""
    d = pd.read_csv(ruta)
    d = d.rename(columns={v: k for k, v in RECUENTOS.items()})
    if len(d) != len(RUNS) * PLIEGUES:
        raise ValueError(f"{ruta}: {len(d)} pliegues")
    uno = d[d["Key_Run"] == RUNS[0]]
    if (uno[["tp", "fp", "tn", "fn"]].to_numpy().sum() != TOTALES_ESPERADOS["total"]
            or uno["tp"].sum() + uno["fn"].sum() != TOTALES_ESPERADOS["DDoS"]):
        raise ValueError(f"{ruta}: los recuentos del run 1 no suman los totales esperados")
    return d


def ejecutar_todo():
    os.makedirs(DIR_CRUDO, exist_ok=True)
    tiempos = {}
    for conjunto, clf, clase in CASOS:
        for n in VALORES_N:
            salida = ruta_cruda(conjunto, clf, n)
            if os.path.exists(salida):
                try:
                    leer_crudo(salida)
                    continue
                except (ValueError, KeyError):
                    os.remove(salida)
            inicio = time.perf_counter()
            r = subprocess.run(comando(ruta_arff(conjunto, n), salida, clase), capture_output=True, text=True)
            t = round(time.perf_counter() - inicio, 1)
            if r.returncode != 0 or not os.path.exists(salida):
                raise SystemExit(f"PARADA: Experimenter fallo con {conjunto} {clf} n={n}:\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
            leer_crudo(salida)
            tiempos[(conjunto, clf, str(n))] = t
            with open(f"{DIR_CRUDO}/tiempos.csv", "a", encoding="utf-8") as f:
                f.write(f"{conjunto},{clf},{n},{t}\n")
            print(f"{conjunto} {clf} n={n}: {t} s", flush=True)


def agregar(conjunto, clf, n):
    d = leer_crudo(ruta_cruda(conjunto, clf, n))
    m = pd.DataFrame([por_recuentos(*f) for f in d[["tp", "fp", "tn", "fn"]].to_numpy()])
    media, inf, sup = ic_corregido(m["mcc"])
    run1 = d[d["Key_Run"] == RUNS[0]]
    return {
        "conjunto": conjunto, "clasificador": clf, "n": n, "mcc_media": media, "mcc_ic_inf": inf, "mcc_ic_sup": sup,
        "f1_ddos": m["f1_ddos"].mean(), "f1_benign": m["f1_benign"].mean(),
        "precision": m["precision"].mean(), "recall": m["recall"].mean(),
        "tp_run1": int(run1["tp"].sum()), "fp_run1": int(run1["fp"].sum()),
        "tn_run1": int(run1["tn"].sum()), "fn_run1": int(run1["fn"].sum()),
    }


def regla_proto_tcp(n):
    """Regla fija proto = tcp -> DDoS, sobre todos los datos (sin pliegues ni IC)."""
    _, atributos, filas = leer_arff(ruta_arff("todo_8", n))
    i = atributos.index("proto")
    tp = fp = tn = fn = 0
    for f in filas:
        ddos, tcp = f[-1] == "DDoS", f[i] == "tcp"
        tp += ddos and tcp
        fp += (not ddos) and tcp
        tn += (not ddos) and (not tcp)
        fn += ddos and (not tcp)
    r = por_recuentos(tp, fp, tn, fn)
    return {"conjunto": "proto", "clasificador": "regla_proto_tcp", "n": n, "mcc_media": r["mcc"], "mcc_ic_inf": np.nan,
            "mcc_ic_sup": np.nan, "f1_ddos": r["f1_ddos"], "f1_benign": r["f1_benign"], "precision": r["precision"],
            "recall": r["recall"], "tp_run1": tp, "fp_run1": fp, "tn_run1": tn, "fn_run1": fn}


def comprobar_frente_al_barrido(tabla):
    """F1 medio de DDoS con J48 + todo_8 frente a results/barrido_sin_ipbytes."""
    barrido = pd.read_csv("results/barrido_sin_ipbytes/resumen_f1_j48.csv")
    barrido = barrido[barrido["clase"] == "DDoS"].assign(n=lambda d: d["n"].astype(str)).set_index("n")["f1_media"]
    filas = []
    for _, f in tabla[(tabla["conjunto"] == "todo_8") & (tabla["clasificador"] == "j48")].iterrows():
        filas.append({"n": f["n"], "f1_experimenter": f["f1_ddos"], "f1_barrido": barrido[str(f["n"])],
                      "diferencia": abs(f["f1_ddos"] - barrido[str(f["n"])])})
    return pd.DataFrame(filas)


def analizar():
    filas = [agregar(c, clf, n) for c, clf, _ in CASOS for n in VALORES_N]
    filas += [regla_proto_tcp(n) for n in VALORES_N]
    tabla = pd.DataFrame(filas)
    tabla.to_csv(f"{DIR}/c_modelos_por_n.csv", index=False, lineterminator="\n")

    comp = comprobar_frente_al_barrido(tabla)
    comp.to_csv(f"{DIR}/c_comprobacion_barrido.csv", index=False, lineterminator="\n")

    def ics(conjunto):
        g = tabla[(tabla["conjunto"] == conjunto) & (tabla["clasificador"] == "j48")]
        return {f["n"]: (f["mcc_media"], f["mcc_ic_inf"], f["mcc_ic_sup"]) for _, f in g.iterrows()}

    principal, fallos = n_estrella(ics(CONJUNTO_COMPORTAMIENTO), ics(CONJUNTO_CONTEXTO_N))
    secundario, fallos_sec = n_estrella(ics(CONJUNTO_COMPORTAMIENTO), ics(CONJUNTO_CONTEXTO_SECUNDARIO))

    lineas = ["c) MODELOS POR N (validacion cruzada 10x10; MCC de DDoS con IC95 corregido; matriz: suma del run 1)", ""]
    orden = [*[(c, "j48") for c in CONJUNTOS], ("todo_10", "zeror"), ("todo_10", "decisionstump"), ("proto", "regla_proto_tcp")]
    for conjunto, clf in orden:
        lineas.append(f"--- {clf} sobre {conjunto}")
        lineas.append("   n    | MCC media [IC95]            | F1 DDoS  | F1 BENIGN | Precision | Exhaust. | TP / FP / TN / FN (run 1)")
        g = tabla[(tabla["conjunto"] == conjunto) & (tabla["clasificador"] == clf)]
        for _, f in g.iterrows():
            ic = "sin IC" if pd.isna(f["mcc_ic_inf"]) else f"[{f['mcc_ic_inf']:.4f}, {f['mcc_ic_sup']:.4f}]"
            lineas.append(f"   {str(f['n']):4s} | {f['mcc_media']:.4f} {ic:21s} | {f['f1_ddos']:.6f} | {f['f1_benign']:.6f}  | "
                          f"{f['precision']:.6f}  | {f['recall']:.6f} | {f['tp_run1']} / {f['fp_run1']} / {f['tn_run1']} / {f['fn_run1']}")
        lineas.append("")
    lineas += ["--- Comprobacion: F1 de DDoS, J48 + todo_8, frente a results/barrido_sin_ipbytes",
               f"   Diferencia maxima: {comp['diferencia'].max():.6f} (n = {comp.loc[comp['diferencia'].idxmax(), 'n']}); "
               f"N con diferencia > 0,001: {list(comp[comp['diferencia'] > 0.001]['n'])}", ""]

    def explicar(titulo, resultado, incumplidas):
        salida = [f"--- {titulo}: N* = {resultado if resultado is not None else 'no definido'}"]
        salida.append(f"   Criterio: lim. inf. IC95 comportamiento >= {TAU} y lim. sup. IC95 contexto < {MCC_CONTEXTO_MAX}, en n y todos los mayores (1..15)")
        for n in REJILLA_N:
            salida.append(f"   n = {n}: " + ("cumple" if not incumplidas[n] else "; ".join(incumplidas[n])))
        return salida

    lineas += explicar(f"Criterio con {CONJUNTO_CONTEXTO_N} (principal)", principal, fallos)
    lineas += [""] + explicar(f"Criterio con {CONJUNTO_CONTEXTO_SECUNDARIO} (secundario)", secundario, fallos_sec)
    return lineas, tabla


if __name__ == "__main__":
    inicio = time.perf_counter()
    if "--solo-analisis" not in sys.argv:
        ejecutar_todo()
    t_ejec = round(time.perf_counter() - inicio, 1)
    inicio = time.perf_counter()
    lineas, _ = analizar()
    lineas += ["", f"Tiempo: ejecucion {t_ejec} s; analisis {round(time.perf_counter() - inicio, 1)} s"]
    open(f"{DIR}/resumen_c.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lineas) + "\n")
    print("\n".join(lineas))
