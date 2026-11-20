"""Control de contexto de Fase 2 (piloto_v4, piloto_v5, piloto_v6) truncado a
N = 1, 2, 3 paquetes por flujo, evaluado con leave-one-execution-out (decision
de Direccion, 07/11/2026: la CV dentro de una sola ejecucion memoriza el
retardo de netem de esa ejecucion, no una senal de ataque genuina; ver
docs/bitacora.md).

Para N >= 3 el contexto (proto, service, conn_state, duration) es el mismo
que para N=3, porque las 4 features siempre se calculan desde los primeros
min(N,3) paquetes del flujo: por eso aqui solo se evalua N en {1, 2, 3}.
"flujo completo" no es un caso aparte de N=3: su "duration" es el lapso de
TODO el flujo, no el de los primeros 3 paquetes (ya medido: MCC=0,799 con
flujo completo frente a 0,833 con N=3 en piloto_v4, con CV dentro de la
ejecucion, antes de la correccion a leave-one-execution-out).

Reutiliza, sin tocar nada de Fase 1 ni de los pilotos ya truncados:
- truncate_pcap, zeek_por_ficheros, unir_conn_logs: igual que en el control
  de un solo piloto.
- label_fase2(df, atacante_ip, legitimo_ip): calcula la ventana real el
  solo (ver docs/bitacora.md, 07/11), ya no recibe inicio_real/fin_real.
- _emparejar (src/ml/prepare_weka.py, kerberos="tolerancia"): hereda la
  clase del flujo completo etiquetado en cada fila truncada.
- muestreo_1a1, arff_fase2: igual que antes, ahora en los dos conjuntos:
  ENTRENAMIENTO (dos ejecuciones unidas) y TEST (la ejecucion dejada fuera),
  cada uno con su propio muestreo 1:1 (semilla 42) para no evaluar sobre un
  conjunto de test desbalanceado (decision de Direccion, 07/11/2026).

La lista de ejecuciones a evaluar se pasa por linea de comandos (nombres de
EJECUCIONES); sin argumentos, usa piloto_v4, piloto_v5 y piloto_v6.

Uso desde la raiz del repo: python -m src.validation.piloto_contexto_n [ejecucion ...]"""
import os
import re
import statistics
import subprocess
import sys
import time

import pandas as pd

from src.capture.pcap_truncator import truncate_pcap
from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import CLASE_ATAQUE, CLASE_LEGITIMO, label_fase2
from src.labeling.muestreo_1a1 import muestreo_1a1
from src.ml.arff_fase2 import arff_fase2
from src.ml.barrido_weka import WEKA_JAR
from src.ml.prepare_weka import _emparejar
from src.validation.validate_truncator import unir_conn_logs, zeek_por_ficheros

EJECUCIONES = {
    "piloto_v4": {"pcap": "prueba_fase1/captura_piloto_v4.pcap",
                  "conn_log_ref": "prueba_fase1/zeek_piloto_v4/conn.log",
                  "atacante_ip": "10.0.2.10", "legitimo_ip": "10.0.1.10"},
    "piloto_v5": {"pcap": "prueba_fase1/captura_piloto_v5.pcap",
                  "conn_log_ref": "prueba_fase1/zeek_piloto_v5/conn.log",
                  "atacante_ip": "10.0.1.10", "legitimo_ip": "10.0.2.10"},
    "piloto_v6": {"pcap": "prueba_fase1/captura_piloto_v6.pcap",
                  "conn_log_ref": "prueba_fase1/zeek_piloto_v6/conn.log",
                  "atacante_ip": "10.0.2.10", "legitimo_ip": "10.0.1.10"},
    "piloto_v7": {"pcap": "prueba_fase1/captura_piloto_v7.pcap",
                  "conn_log_ref": "prueba_fase1/zeek_piloto_v7/conn.log",
                  "atacante_ip": "10.0.1.10", "legitimo_ip": "10.0.2.10"},
    "piloto_v8": {"pcap": "prueba_fase1/captura_piloto_v8.pcap",
                  "conn_log_ref": "prueba_fase1/zeek_piloto_v8/conn.log",
                  "atacante_ip": "10.0.2.10", "legitimo_ip": "10.0.1.10"},
    "piloto_v9": {"pcap": "prueba_fase1/captura_piloto_v9.pcap",
                  "conn_log_ref": "prueba_fase1/zeek_piloto_v9/conn.log",
                  "atacante_ip": "10.0.1.10", "legitimo_ip": "10.0.2.10"},
}
_IP_NODO = {"W1": "10.0.1.10", "W2": "10.0.2.10"}
_ATACANTE_DEF = {1: "W1", 2: "W2", 3: "W2", 4: "W1", 5: "W1", 6: "W2", 7: "W2", 8: "W1"}  # prerregistro 08/11
for _n, _nodo in _ATACANTE_DEF.items():
    EJECUCIONES[f"def_{_n}"] = {
        "pcap": f"prueba_fase1/captura_def_{_n}.pcap",
        "conn_log_ref": f"prueba_fase1/zeek_def_{_n}/conn.log",
        "atacante_ip": _IP_NODO[_nodo],
        "legitimo_ip": _IP_NODO["W2" if _nodo == "W1" else "W1"],
    }

_ATACANTE_2B = {1: "W1", 2: "W2", 3: "W2", 4: "W1"}  # serie 2b (prerregistro 19/11, aclaracion cd6c2e6)
for _n, _nodo in _ATACANTE_2B.items():
    EJECUCIONES[f"2b_{_n}"] = {
        "pcap": f"prueba_fase1/captura_2b_{_n}.pcap",
        "conn_log_ref": f"prueba_fase1/zeek_2b_{_n}/conn.log",
        "atacante_ip": _IP_NODO[_nodo],
        "legitimo_ip": _IP_NODO["W2" if _nodo == "W1" else "W1"],
    }
EJECUCIONES["viab_2a"] = {  # captura de viabilidad de 2a (Edge legitimo, 150 s); descriptivo, no es serie (prerregistro 20/11)
    "pcap": "prueba_fase1/viab_2a_edge_20-11.pcap",
    "conn_log_ref": "prueba_fase1/zeek_viab_2a_edge/conn.log",
    "atacante_ip": None, "legitimo_ip": "10.0.1.10",
}
VALORES_N = [1, 2, 3]
SEMILLA = 42
DIR_TRABAJO = "prueba_fase1/loeo"  # ARFF de train/test del leave-one-execution-out, sin git


def truncar_y_unir(ejecucion, n):
    """Pcaps truncados a n paquetes por flujo + Zeek por ocurrencia + union.
    Devuelve el conn.log truncado unico de esa ejecucion a ese n."""
    cfg = EJECUCIONES[ejecucion]
    contadores = truncate_pcap(cfg["pcap"], cfg["conn_log_ref"], f"data/truncados/{ejecucion}", n)
    conn_logs = zeek_por_ficheros(f"{ejecucion}_n{n}", contadores["num_ficheros"])
    destino = f"data/zeek/{ejecucion}_n{n}_conn.log"
    unir_conn_logs(conn_logs, destino)
    return destino


def contexto_de_ejecucion(ejecucion, n, referencia_etiquetada, reutilizar=False):
    """Filas truncadas de esa ejecucion a n paquetes, con la "clase" heredada
    de referencia_etiquetada (duration es el del flujo truncado, no el del
    flujo completo). reutilizar=True usa el conn.log truncado ya existente
    (data/zeek/{ejecucion}_n{n}_conn.log) si empareja por completo con la
    referencia; si falta o esta incompleto, vuelve a truncar y pasar Zeek."""
    cache = f"data/zeek/{ejecucion}_n{n}_conn.log"
    if reutilizar and os.path.exists(cache):
        try:
            return contexto_de_ejecucion_desde(cache, ejecucion, n, referencia_etiquetada)
        except RuntimeError:
            print(f"  [{ejecucion}, N={n}] cache incompleta, se regenera")
    return contexto_de_ejecucion_desde(truncar_y_unir(ejecucion, n), ejecucion, n, referencia_etiquetada)


def contexto_de_ejecucion_desde(destino, ejecucion, n, referencia_etiquetada):
    trunc = read_conn_log(destino)
    pares = _emparejar(referencia_etiquetada, trunc, kerberos="tolerancia")
    if not len(pares) == len(trunc) == len(referencia_etiquetada):
        raise RuntimeError(f"[{ejecucion}, N={n}] emparejamiento incompleto: {len(pares)} pares, "
                           f"{len(trunc)} truncadas, {len(referencia_etiquetada)} en la referencia")
    combinado = trunc.loc[pares["trunc"]].copy()
    combinado["clase"] = referencia_etiquetada.loc[pares["ref"], "clase"].to_numpy()
    print(f"  [{ejecucion}, N={n}] Emparejadas {len(pares)} de {len(trunc)} filas truncadas "
          f"({len(referencia_etiquetada)} en la referencia)")
    return combinado


def ejecutar_clasificador(ruta_train, ruta_test, clasificador=("weka.classifiers.trees.J48",)):
    """Entrena con ruta_train y evalua sobre ruta_test (-T) con el clasificador de
    Weka dado (nombre de clase y opciones). Por defecto J48 con parametros por
    defecto. Devuelve dict con mcc (nan si Weka imprime "?"), tp, fn, fp, tn,
    tpr, tnr (positivo = DDoS)."""
    r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR,
                        *clasificador, "-t", ruta_train, "-T", ruta_test],
                       capture_output=True, text=True)
    return parsear_salida_weka(r.stdout, r.stderr)


def ejecutar_j48_train_test(ruta_train, ruta_test):
    r = ejecutar_clasificador(ruta_train, ruta_test)
    return r["mcc"], r["tpr"], r["tnr"]


def parsear_salida_weka(stdout, stderr=""):
    """Por defecto Weka tambien imprime antes una validacion cruzada sobre el
    propio train (sin -no-cv): "=== Error on test data ===" separa esa CV (se
    descarta) de la evaluacion real sobre el test, que es la que se usa aqui.
    Si el MCC sale "?" (modelo que predice una sola clase), mcc = nan."""
    ev = stdout.split("=== Error on test data ===", 1)
    if len(ev) != 2:
        raise RuntimeError(f"Weka no imprimio la evaluacion sobre el test:\n{stdout[-1500:]}\n{stderr[-1500:]}")
    m = re.search(r"Weighted Avg\.\s+(?:-?[\d.]+|\?)\s+(?:-?[\d.]+|\?)\s+(?:-?[\d.]+|\?)\s+"
                  r"(?:-?[\d.]+|\?)\s+(?:-?[\d.]+|\?)\s+(-?[\d.]+|\?)", ev[1])
    if not m:
        raise RuntimeError(f"No se encontro el MCC en la salida:\n{ev[1][:1000]}")
    mcc = float(m.group(1)) if m.group(1) != "?" else float("nan")

    # Positivo = DDoS. Filas de la matriz: "  a  b |  a = CLASE"
    filas = re.findall(r"^\s*(\d+)\s+(\d+)\s*\|\s*\w\s*=\s*(\w+)", ev[1], re.M)
    orden = [c for _, _, c in filas]
    valores = {c: (int(a), int(b)) for a, b, c in filas}
    i_d, i_b = orden.index("DDoS"), orden.index("BENIGN")
    tp, fn = valores["DDoS"][i_d], valores["DDoS"][i_b]
    fp, tn = valores["BENIGN"][i_d], valores["BENIGN"][i_b]
    tpr = tp / (tp + fn) if tp + fn else float("nan")
    tnr = tn / (tn + fp) if tn + fp else float("nan")
    return {"mcc": mcc, "tp": tp, "fn": fn, "fp": fp, "tn": tn, "tpr": tpr, "tnr": tnr}


def ejecutar_control(ejecuciones):
    """Control de contexto con leave-one-execution-out sobre la lista de
    nombres de ejecuciones dada (claves de EJECUCIONES). Devuelve las filas
    de resultado (n, fuera, filas_train, filas_test, mcc)."""
    os.makedirs(DIR_TRABAJO, exist_ok=True)

    referencias = {}
    for ejecucion in ejecuciones:
        cfg = EJECUCIONES[ejecucion]
        df = read_conn_log(cfg["conn_log_ref"])
        referencias[ejecucion] = label_fase2(df, atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])

    contextos = {}  # (ejecucion, n) -> DataFrame con "clase"
    for ejecucion in ejecuciones:
        for n in VALORES_N:
            print(f"=== {ejecucion}, N={n} ===")
            contextos[(ejecucion, n)] = contexto_de_ejecucion(ejecucion, n, referencias[ejecucion])

    filas = []
    for n in VALORES_N:
        for fuera in ejecuciones:
            entrenamiento = pd.concat([contextos[(e, n)] for e in ejecuciones if e != fuera])
            entrenamiento = entrenamiento[entrenamiento["clase"].isin([CLASE_ATAQUE, CLASE_LEGITIMO])]
            entrenamiento_muestreado = muestreo_1a1(entrenamiento, semilla=SEMILLA)

            test = contextos[(fuera, n)]
            test = test[test["clase"].isin([CLASE_ATAQUE, CLASE_LEGITIMO])]
            test = muestreo_1a1(test, semilla=SEMILLA)

            ruta_train = f"{DIR_TRABAJO}/train_n{n}_sin_{fuera}.arff"
            ruta_test = f"{DIR_TRABAJO}/test_n{n}_{fuera}.arff"
            resumen_train = arff_fase2(entrenamiento_muestreado, ruta_train, relacion=f"contexto8_n{n}_sin_{fuera}")
            resumen_test = arff_fase2(test, ruta_test, relacion=f"contexto8_n{n}_{fuera}")

            mcc, tpr, tnr = ejecutar_j48_train_test(ruta_train, ruta_test)
            filas.append({"n": n, "fuera": fuera, "filas_train": resumen_train["filas"],
                          "filas_test": resumen_test["filas"], "mcc": mcc, "tpr": tpr, "tnr": tnr})
            print(f"  N={n}, fuera={fuera}: train={resumen_train['filas']} filas, "
                  f"test={resumen_test['filas']} filas, MCC={mcc:.3f}, TPR={tpr:.3f}, TNR={tnr:.3f}")
    return filas


if __name__ == "__main__":
    inicio_total = time.perf_counter()
    nombres = sys.argv[1:] or ["piloto_v4", "piloto_v5", "piloto_v6"]
    desconocidas = [e for e in nombres if e not in EJECUCIONES]
    if desconocidas:
        raise ValueError(f"ejecucion(es) sin configurar en EJECUCIONES: {desconocidas}")

    filas = ejecutar_control(nombres)

    print("\n=== Resumen ===")
    print(f"{'N':3s} | {'fuera':10s} | MCC    | TPR   | TNR")
    for f in filas:
        print(f"{f['n']:3d} | {f['fuera']:10s} | {f['mcc']:.3f} | {f['tpr']:.3f} | {f['tnr']:.3f}")

    print("\nMedia y desviacion tipica (muestral) por N, MCC no definido = 0")
    for n in VALORES_N:
        mccs = [0.0 if f["mcc"] != f["mcc"] else f["mcc"] for f in filas if f["n"] == n]
        print(f"N={n}: media={statistics.mean(mccs):.3f}, sd={statistics.stdev(mccs):.3f}")
    print(f"\nTiempo total: {round(time.perf_counter() - inicio_total, 1)} s")
