"""Analisis descriptivo prerregistrado el 20/11 (docs/bitacora.md): el J48 de (i) (8 definitivas, union 1:1, semilla 42,
N = 4, comportamiento; ARFF de entrenamiento reutilizado) aplicado a la captura de viabilidad de 2a (Edge legitimo, 150 s).
Legitimo = origen 10.0.1.10 hacia el puerto 80; el resto, aparte ("otro"). Informa: n de flujos, % predicho como ataque y
orig_bytes a N = 4 (minimo, mediana, maximo). Descriptivo; no es una serie. Desde la raiz: python -m src.validation.viab_2a_modelo"""
import os
import subprocess

import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import CLASE_LEGITIMO, CLASE_OTRO, label_fase2
from src.ml.arff_fase2 import arff_fase2
from src.ml.barrido_weka import WEKA_JAR
from src.validation.analisis_loo import COLUMNAS_USADAS
from src.validation.piloto_contexto_n import EJECUCIONES, contexto_de_ejecucion_desde, parsear_salida_weka, truncar_y_unir
from src.validation.validate_truncator import repo_en_wsl

E = "viab_2a"
SALIDA = "results/viab_2a"
TRAIN = "prueba_fase1/loeo_analisis_2b/modelo8_n4_train.arff"
TEST = "prueba_fase1/loeo_analisis_2b/viab_2a_n4_test.arff"

cfg = EJECUCIONES[E]
if not os.path.exists(cfg["conn_log_ref"]):
    r, d = repo_en_wsl(), os.path.dirname(cfg["conn_log_ref"])
    os.makedirs(d, exist_ok=True)
    orden = f"cd {r}/{d} && /opt/zeek/bin/zeek -C -r {r}/{cfg['pcap']}\n"
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-lc", "bash -s"], input=orden.encode(), check=True)

ref = label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=None, legitimo_ip=cfg["legitimo_ip"])
ref.loc[(ref["clase"] == CLASE_LEGITIMO) & (pd.to_numeric(ref["id.resp_p"]) != 80), "clase"] = CLASE_OTRO
print("flujos por clase (referencia):", ref["clase"].value_counts().to_dict())

d = contexto_de_ejecucion_desde(truncar_y_unir(E, 4), E, 4, ref)
otros = int((d["clase"] == CLASE_OTRO).sum())
d = d[d["clase"] == CLASE_LEGITIMO][COLUMNAS_USADAS].copy()
arff_fase2(d, TEST, relacion="viab_2a_n4_comportamiento", conjunto="comportamiento")
r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR, "weka.classifiers.trees.J48",
                    "-t", TRAIN, "-T", TEST], capture_output=True, text=True)
os.makedirs(SALIDA, exist_ok=True)
open(f"{SALIDA}/viab_2a_weka_salida.txt", "w", encoding="utf-8", newline="\n").write(r.stdout)
m = parsear_salida_weka(r.stdout, r.stderr)
assert m["tp"] + m["fn"] == 0 and m["fp"] + m["tn"] == len(d), "la matriz no suma los flujos legitimos"
ob = pd.to_numeric(d["orig_bytes"])
fila = {"flujos_legitimos": len(d), "otro_aparte": otros, "predichos_ataque": m["fp"], "pct_predichos_ataque": 100 * m["fp"] / len(d),
        "orig_bytes_n4_min": ob.min(), "orig_bytes_n4_mediana": ob.median(), "orig_bytes_n4_max": ob.max()}
pd.DataFrame([fila]).to_csv(f"{SALIDA}/viab_2a.csv", index=False, lineterminator="\n")
print(fila)
print("orig_bytes N=4, valores:", ob.value_counts().sort_index().to_dict())
