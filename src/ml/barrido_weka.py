"""Barrido de Weka sobre los ARFF del DDoS (seccion 5 de la especificacion).

Para cada n (REJILLA_N + "full") y cada semilla, ejecuta el clasificador con
las opciones por defecto de Weka 3.8.6 y validacion cruzada de 10:

    java "-Duser.language=en" "-Duser.country=US" -Xmx4g -cp <weka.jar> <clase> -t <arff> -x 10 -s <seed> -v

- La salida va a results/barrido/ddos_{n}_{clf}_s{seed}.txt (UTF-8), con un
  .json al lado con el comando exacto y el tiempo. Se valida por su contenido
  (Weka devuelve 0 aunque falle). Reanudable: si la salida existe y es valida,
  no se repite.
- Weka por linea de comandos no imprime una linea "Scheme" ni "Options" cuando
  no se le pasan opciones. Las opciones efectivas se obtienen una vez por
  clasificador con weka.core.Utils.toCommandLine (jshell) y se registran en
  la columna "opciones"; en Random Forest se comprueba que incluyen -S 1.
- Las metricas por clase (precision, recall, F1) se calculan a partir de los
  recuentos enteros de la matriz de confusion, no de los valores impresos.

Uso desde la raiz del repo:
    python -m src.ml.barrido_weka <clf> [--variante sin_ipbytes|exploratoria_10car]
                                  [--n 4 full ...] [--seeds 1 ...] [--confirmado]
La variante por defecto es VARIANTE_PRINCIPAL (sin_ipbytes): ARFF en
data/weka_sin_ipbytes/ y salidas en results/barrido_sin_ipbytes/. La de 10
caracteristicas (exploratoria_10car) usa data/weka/ y results/barrido/.
Sin --n/--seeds se lanza el barrido completo, que para un clasificador
distinto de CLASIFICADOR_BARRIDO exige --confirmado."""
import csv
import glob
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time

from src.ml.config_barrido import (
    CLASIFICADOR_BARRIDO, CLASIFICADORES, REFERENCIAS, REJILLA_N, SEMILLAS, VARIANTE_PRINCIPAL, VARIANTES,
)

# Clasificadores del barrido y de referencia (ZeroR, OneR): mismo protocolo
TODOS_LOS_CLASIFICADORES = {**CLASIFICADORES, **REFERENCIAS}

WEKA_JAR = r"C:\Program Files\Weka-3-8-6\weka.jar"
MARCAS_VALIDAS = ("Stratified cross-validation", "Detailed Accuracy By Class", "Confusion Matrix")


def nombre_n(n):
    return "full" if n == "full" else f"n{n}"


def dir_salidas(variante=VARIANTE_PRINCIPAL):
    return VARIANTES[variante]["dir_resultados"]


def ruta_arff(n, variante=VARIANTE_PRINCIPAL):
    return f"{VARIANTES[variante]['dir_arff']}/ddos_{nombre_n(n)}.arff"


def ruta_clave(n):
    return f"data/weka/ddos_{nombre_n(n)}_clave.csv"


def ruta_salida(clf, n, seed, variante=VARIANTE_PRINCIPAL):
    return f"{dir_salidas(variante)}/ddos_{nombre_n(n)}_{clf}_s{seed}.txt"


def comando(clf, n, seed, variante=VARIANTE_PRINCIPAL):
    return ["java", "-Duser.language=en", "-Duser.country=US", "-Xmx4g", "-cp", WEKA_JAR, TODOS_LOS_CLASIFICADORES[clf],
            "-t", ruta_arff(n, variante), "-x", "10", "-s", str(seed), "-v"]


def opciones_por_defecto(clf):
    """Linea de comandos completa del clasificador con sus opciones por defecto
    (equivalente a la linea "Scheme" del Explorer)."""
    fd, script = tempfile.mkstemp(suffix=".jsh")
    with os.fdopen(fd, "w") as f:
        f.write(f'System.out.println("OPCIONES|" + weka.core.Utils.toCommandLine(new {TODOS_LOS_CLASIFICADORES[clf]}()));\n/exit\n')
    try:
        r = subprocess.run(["jshell", "--class-path", WEKA_JAR, "-q", script], capture_output=True, text=True, check=True)
    finally:
        os.remove(script)
    lineas = [l.split("|", 1)[1] for l in r.stdout.splitlines() if l.startswith("OPCIONES|")]
    if len(lineas) != 1:
        raise RuntimeError(f"no se pudieron obtener las opciones de {clf}: {r.stdout}{r.stderr}")
    opciones = lineas[0].strip()
    if clf == "rf" and not re.search(r"(^|\s)-S 1(\s|$)", opciones):
        raise SystemExit(f"PARADA: Random Forest no tiene -S 1 por defecto: {opciones}")
    return opciones


def salida_valida(texto):
    return all(m in texto for m in MARCAS_VALIDAS) and "Weka exception" not in texto


def parsear_salida(texto):
    """Total de instancias, clases, matriz de confusion (enteros) y valores
    impresos por clase (precision, recall, F-Measure; None si Weka imprime '?')."""
    total = int(re.search(r"Total Number of Instances\s+(\d+)", texto).group(1))

    bloque = texto.split("=== Confusion Matrix ===", 1)[1]
    clases, matriz = [], []
    for linea in bloque.splitlines():
        m = re.match(r"^\s*([\d\s]+)\|\s*\w+\s*=\s*(\S+)\s*$", linea)
        if m:
            matriz.append([int(x) for x in m.group(1).split()])
            clases.append(m.group(2))
    if not matriz or any(len(f) != len(matriz) for f in matriz):
        raise ValueError("matriz de confusion no cuadrada o vacia")

    impreso = {}
    detalle = texto.split("=== Detailed Accuracy By Class ===", 1)[1].split("=== Confusion Matrix ===")[0]
    for linea in detalle.splitlines():
        partes = linea.split()
        if partes and partes[-1] in clases and not linea.startswith("Weighted"):
            valor = lambda s: None if s == "?" else float(s)
            impreso[partes[-1]] = tuple(valor(s) for s in partes[2:5])
    return {"total": total, "clases": clases, "matriz": matriz, "impreso": impreso}


def metricas_por_clase(clases, matriz):
    """tp, fp, fn, tn, precision, recall y F1 de cada clase desde los recuentos.
    Una metrica indefinida (division por 0) vale NaN."""
    total = sum(map(sum, matriz))
    filas = []
    for i, clase in enumerate(clases):
        tp = matriz[i][i]
        fp = sum(matriz[j][i] for j in range(len(clases))) - tp
        fn = sum(matriz[i]) - tp
        tn = total - tp - fp - fn
        precision = tp / (tp + fp) if tp + fp else math.nan
        recall = tp / (tp + fn) if tp + fn else math.nan
        f1 = 2 * precision * recall / (precision + recall) if precision + recall > 0 else math.nan
        filas.append({"clase": clase, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                      "precision": precision, "recall": recall, "f1": f1})
    return filas


def _filas_clave(n):
    with open(ruta_clave(n), encoding="utf-8") as f:
        return sum(1 for _ in f) - 1


def ejecutar(clf, n, seed, variante=VARIANTE_PRINCIPAL):
    """Ejecuta (o reutiliza) una corrida y devuelve (texto, tiempo_s, reutilizada)."""
    salida = ruta_salida(clf, n, seed, variante)
    meta = salida[:-4] + ".json"
    if os.path.exists(salida) and os.path.exists(meta):
        with open(salida, encoding="utf-8") as f:
            texto = f.read()
        if salida_valida(texto):
            with open(meta, encoding="utf-8") as f:
                return texto, json.load(f)["tiempo_s"], True

    cmd = comando(clf, n, seed, variante)
    inicio = time.perf_counter()
    r = subprocess.run(cmd, capture_output=True, text=True)
    tiempo = round(time.perf_counter() - inicio, 1)
    if "OutOfMemoryError" in r.stderr or "OutOfMemoryError" in r.stdout:
        raise SystemExit(f"PARADA: {clf} n={n} seed={seed} se queda sin memoria con -Xmx4g")
    if not salida_valida(r.stdout):
        raise SystemExit(f"PARADA: salida no valida de {clf} n={n} seed={seed}:\n{r.stdout[:2000]}\n{r.stderr[:2000]}")

    os.makedirs(dir_salidas(variante), exist_ok=True)
    with open(salida, "w", encoding="utf-8", newline="\n") as f:
        f.write(r.stdout)
    with open(meta, "w", encoding="utf-8") as f:
        json.dump({"comando": subprocess.list2cmdline(cmd), "tiempo_s": tiempo}, f, indent=1)
    return r.stdout, tiempo, False


def escribir_metricas(clf, opciones, variante=VARIANTE_PRINCIPAL):
    """Reconstruye results/barrido/metricas_{clf}.csv desde todas las salidas validas."""
    filas = []
    for salida in sorted(glob.glob(f"{dir_salidas(variante)}/ddos_*_{clf}_s*.txt")):
        m = re.match(rf"ddos_(full|n\d+)_{clf}_s(\d+)\.txt$", os.path.basename(salida))
        if not m:
            continue
        n = "full" if m.group(1) == "full" else int(m.group(1)[1:])
        with open(salida, encoding="utf-8") as f:
            texto = f.read()
        if not salida_valida(texto):
            continue
        with open(salida[:-4] + ".json", encoding="utf-8") as f:
            tiempo = json.load(f)["tiempo_s"]
        p = parsear_salida(texto)
        for fila in metricas_por_clase(p["clases"], p["matriz"]):
            filas.append({"clf": clf, "opciones": opciones, "n": n, "seed": int(m.group(2)), **fila, "tiempo_s": tiempo})
    columnas = ["clf", "opciones", "n", "seed", "clase", "tp", "fp", "fn", "tn", "precision", "recall", "f1", "tiempo_s"]
    with open(f"{dir_salidas(variante)}/metricas_{clf}.csv", "w", encoding="utf-8", newline="") as f:
        escritor = csv.DictWriter(f, fieldnames=columnas, lineterminator="\n")
        escritor.writeheader()
        escritor.writerows(filas)
    return len(filas)


def _lista(argumentos, opcion):
    if opcion not in argumentos:
        return None
    valores = []
    for a in argumentos[argumentos.index(opcion) + 1:]:
        if a.startswith("--"):
            break
        valores.append(a if a == "full" else int(a))
    return valores


if __name__ == "__main__":
    argumentos = sys.argv[1:]
    clf = argumentos[0]
    if clf not in TODOS_LOS_CLASIFICADORES:
        raise SystemExit(f"clasificador desconocido: {clf}; opciones: {list(TODOS_LOS_CLASIFICADORES)}")
    variante = argumentos[argumentos.index("--variante") + 1] if "--variante" in argumentos else VARIANTE_PRINCIPAL
    if variante not in VARIANTES:
        raise SystemExit(f"variante desconocida: {variante}; opciones: {list(VARIANTES)}")
    ns, semillas = _lista(argumentos, "--n"), _lista(argumentos, "--seeds")
    completo = ns is None and semillas is None
    if completo and clf != CLASIFICADOR_BARRIDO and "--confirmado" not in argumentos:
        raise SystemExit(f"el barrido completo con {clf} necesita confirmacion (--confirmado)")
    ns = ns or REJILLA_N + ["full"]
    semillas = semillas or SEMILLAS

    opciones = opciones_por_defecto(clf)
    print(f"{clf} (variante {variante}): {opciones}")
    for n in ns:
        filas_clave = _filas_clave(n)
        for seed in semillas:
            texto, tiempo, reutilizada = ejecutar(clf, n, seed, variante)
            total = parsear_salida(texto)["total"]
            if total != filas_clave:
                raise SystemExit(f"PARADA: {clf} n={n} seed={seed}: {total} instancias y la clave tiene {filas_clave}")
            print(f"  n={n} seed={seed}: {tiempo} s{' (reutilizada)' if reutilizada else ''}", flush=True)
    print(f"{dir_salidas(variante)}/metricas_{clf}.csv: {escribir_metricas(clf, opciones, variante)} filas")
