"""EXPLORATORIO POSTERIOR (20/11, ver docs/bitacora.md): hechos medidos sobre el salto del MCC de comportamiento en N = 9 de la
serie 2b (~0,27). No da causas.
 1. Peticiones por conexion (http.log de Zeek, max(trans_depth) por uid; 0 si la conexion no tiene entradas) por clase de label_fase2.
 2. Conexiones con mas de 1 peticion, legitimas frente a ataque.
 3. Arbol de J48 en N = 9 en cada pliegue del LOO de 2b (ARFF ya generados por analisis_2b), con comprobacion de la matriz frente a
    results/ataque2b/loo/loo_2b_j48.csv.
Desde la raiz: python -m src.validation.explor_2b_n9"""
import io
import re
import subprocess

import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2
from src.ml.barrido_weka import WEKA_JAR
from src.validation.piloto_contexto_n import EJECUCIONES, parsear_salida_weka

SALIDA = "results/ataque2b"
RUNS = [f"2b_{k}" for k in range(1, 5)]


def leer_zeek(ruta):
    lineas = open(ruta, encoding="utf-8").read().splitlines()
    campos = next(l for l in lineas if l.startswith("#fields")).split("\t")[1:]
    return pd.read_csv(io.StringIO("\n".join(l for l in lineas if not l.startswith("#"))), sep="\t", names=campos, na_values="-", dtype=str)


filas = []
for e in RUNS:
    cfg = EJECUCIONES[e]
    conn = label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])
    http = leer_zeek(cfg["conn_log_ref"].replace("conn.log", "http.log"))
    peticiones = http.assign(depth=http["trans_depth"].astype(int)).groupby("uid")["depth"].max()
    n_http = http.groupby("uid").size()
    conn = conn.assign(peticiones=conn["uid"].map(peticiones).fillna(0).astype(int), filas_http=conn["uid"].map(n_http).fillna(0).astype(int))
    for clase in ("ataque", "legitimo"):
        g = conn[conn["clase"] == clase]["peticiones"]
        filas.append({"ejecucion": e, "clase": clase, "conexiones": len(g), "sin_peticion_en_http_log": int((g == 0).sum()),
                      "con_1_peticion": int((g == 1).sum()), "con_mas_de_1": int((g > 1).sum()),
                      "peticiones_min": int(g.min()), "peticiones_mediana": float(g.median()), "peticiones_max": int(g.max()),
                      "peticiones_totales": int(g.sum()),
                      "distribucion": str(g.value_counts().sort_index().to_dict()).replace(",", ";")})
    chk = (conn["peticiones"] != conn["filas_http"]) & (conn["peticiones"] > 0)
    print(e, "conexiones con max(trans_depth) distinto del numero de filas http:", int(chk.sum()), "| filas http sin conexion en conn.log:",
          int((~http["uid"].isin(conn["uid"])).sum()))
d = pd.DataFrame(filas)
d.to_csv(f"{SALIDA}/exploratorio_peticiones_por_conexion.csv", index=False, lineterminator="\n")
pd.set_option("display.width", 250, "display.max_columns", 30)
print(d.to_string())

loo = pd.read_csv(f"{SALIDA}/loo/loo_2b_j48.csv", dtype=str)
arboles = []
for k, e in enumerate(RUNS, start=1):
    base = f"prueba_fase1/loeo_analisis_2b/j48_union_comportamiento_n9"
    r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR, "weka.classifiers.trees.J48",
                        "-t", f"{base}_train_sin_{e}.arff", "-T", f"{base}_test_{e}.arff"], capture_output=True, text=True)
    arbol = r.stdout.split("J48 pruned tree", 1)[1].split("Time taken to build model", 1)[0].strip()
    m = parsear_salida_weka(r.stdout, r.stderr)
    ref = loo[(loo["conjunto"] == "comportamiento") & (loo["N"] == "9") & (loo["ejecucion_test"] == e)].iloc[0]
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == tuple(int(ref[c]) for c in ("TP", "FN", "FP", "TN")), f"{e}: la matriz no coincide con el LOO"
    open(f"{SALIDA}/exploratorio_arbol_n9_{e}.txt", "w", encoding="utf-8", newline="\n").write(arbol + "\n")
    divs = re.findall(r"^[| ]*(\w+) (<=|>) ([\d.]+)", arbol, flags=re.M)
    arboles.append({"pliegue": k, "ejecucion_test": e, "hojas": int(re.search(r"Number of Leaves\s*:\s*(\d+)", arbol).group(1)),
                    "divisiones": "; ".join(f"{a} {o} {u}" for a, o, u in divs), "TP": m["tp"], "FN": m["fn"], "FP": m["fp"], "TN": m["tn"]})
    print(f"\n--- N = 9, pliegue {k} (test {e}); matriz coincide con el LOO ---\n{arbol}")
pd.DataFrame(arboles).to_csv(f"{SALIDA}/exploratorio_arboles_n9.csv", index=False, lineterminator="\n")
print(pd.DataFrame(arboles).to_string())
