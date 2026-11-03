"""Paso 3b: interpretacion del barrido del DDoS. Salidas en results/interpretacion/.

a) N = 1, por clase: recuento y % por proto y conn_state (sin_ipbytes) y los
   5 valores mas frecuentes de orig_ip_bytes (exploratoria_10car).
b) N = 2, por clase: percentiles 10, 50 y 90 de duration; BENIGN dividida por
   destino (192.168.10.0/24 frente a externo, y 192.168.10.50:80).
c) Conexiones BENIGN con origen 172.16.0.1: clase predicha en cada N y en las
   dos variantes (semilla 1). Se anade un atributo ID con el filtro AddID de
   Weka y se clasifica con FilteredClassifier (Remove -R 1 + J48 por defecto),
   sacando las predicciones con -classifications. Comprobacion obligatoria: la
   matriz de confusion (y por tanto el F1) debe coincidir exactamente con la
   del barrido para ese N y la semilla 1; si no, se para.
d) Resumen de las referencias ZeroR y OneR (las ejecuta barrido_weka.py).

Uso desde la raiz del repo: python -m src.ml.interpretacion_3b [a b c d]"""
import ipaddress
import os
import subprocess
import sys

import numpy as np
import pandas as pd

from src.ml.barrido_weka import (
    WEKA_JAR, metricas_por_clase, nombre_n, parsear_salida, ruta_arff, ruta_salida, salida_valida,
)
from src.ml.config_barrido import REJILLA_N, VARIANTES
from src.ml.variantes import leer_arff

DIR = "results/interpretacion"
DIR_ID = "data/interpretacion"
ORIGEN_WEB = "172.16.0.1"
RED_INTERNA = ipaddress.ip_network("192.168.10.0/24")
JAVA = ["java", "-Duser.language=en", "-Duser.country=US", "-Xmx4g", "-cp", WEKA_JAR]


def _clave(n):
    return pd.read_csv(f"data/weka/ddos_{nombre_n(n)}_clave.csv", dtype={"ts_ref": str})


def _arff(ruta):
    _, atributos, filas = leer_arff(ruta)
    return pd.DataFrame(filas, columns=atributos)


def _guardar(df, nombre):
    os.makedirs(DIR, exist_ok=True)
    df.to_csv(f"{DIR}/{nombre}", index=False, lineterminator="\n")
    return df


# ---------------------------------------------------------------- a) N = 1
def parte_a():
    d = _arff(ruta_arff(1, "sin_ipbytes"))
    filas = []
    for atributo in ["proto", "conn_state"]:
        for clase, g in d.groupby("class"):
            for valor, c in g[atributo].value_counts().items():
                filas.append({"atributo": atributo, "clase": clase, "valor": valor, "recuento": int(c),
                              "porcentaje": 100 * c / len(g)})
    a1 = _guardar(pd.DataFrame(filas), "a_n1_proto_conn_state.csv")

    e = _arff(ruta_arff(1, "exploratoria_10car"))
    filas = []
    for clase, g in e.groupby("class"):
        for rango, (valor, c) in enumerate(g["orig_ip_bytes"].astype(float).value_counts().head(5).items(), start=1):
            filas.append({"clase": clase, "rango": rango, "orig_ip_bytes": valor, "recuento": int(c),
                          "porcentaje": 100 * c / len(g)})
    a2 = _guardar(pd.DataFrame(filas), "a_n1_orig_ip_bytes_top5.csv")
    return a1, a2


# ---------------------------------------------------------------- b) N = 2
def parte_b():
    k = _clave(2)
    destino = k["id.resp_h"].map(lambda h: ipaddress.ip_address(h) in RED_INTERNA)
    web = (k["id.resp_h"] == "192.168.10.50") & (k["id.resp_p"] == 80)
    benigna = k["label"] == "BENIGN"
    grupos = {
        "DDoS": k["label"] == "DDoS",
        "BENIGN (todas)": benigna,
        "BENIGN destino 192.168.10.0/24": benigna & destino,
        "BENIGN destino externo": benigna & ~destino,
        "BENIGN destino 192.168.10.50:80": benigna & web,
    }
    filas = []
    for grupo, m in grupos.items():
        d = k.loc[m, "duration"].astype(float)
        filas.append({"grupo": grupo, "conexiones": int(m.sum()),
                      **{f"p{p}_s": float(np.percentile(d, p)) if len(d) else np.nan for p in (10, 50, 90)}})
    return _guardar(pd.DataFrame(filas), "b_n2_duration_por_grupo.csv")


# ---------------------------------------------------------------- c) 172.16.0.1
def _con_id(arff, destino):
    os.makedirs(os.path.dirname(destino), exist_ok=True)
    r = subprocess.run([*JAVA, "weka.filters.unsupervised.attribute.AddID", "-i", arff, "-o", destino],
                       capture_output=True, text=True)
    otras = [l for l in (r.stdout + r.stderr).splitlines() if "Exception" in l and "InaccessibleObject" not in l]
    if r.returncode != 0 or otras or not os.path.exists(destino):
        raise SystemExit(f"PARADA: AddID fallo con {arff}:\n{r.stdout}\n{r.stderr}")


def comando_filtrado(arff_id, seed=1):
    return [*JAVA, "weka.classifiers.meta.FilteredClassifier",
            "-F", "weka.filters.unsupervised.attribute.Remove -R 1",
            "-W", "weka.classifiers.trees.J48",
            "-t", arff_id, "-x", "10", "-s", str(seed), "-v",
            "-classifications", "weka.classifiers.evaluation.output.prediction.CSV -p 1"]


def predicciones(texto):
    """{ID: clase predicha} del bloque CSV de predicciones de Weka."""
    bloque = texto.split("=== Predictions on test data ===", 1)[1]
    lineas = [l for l in bloque.strip().splitlines()]
    cabecera = lineas[0].split(",")
    i_pred, i_id = cabecera.index("predicted"), len(cabecera) - 1
    resultado = {}
    for l in lineas[1:]:
        if not l.strip() or l.startswith("==="):
            break
        partes = l.split(",")
        resultado[int(float(partes[i_id]))] = partes[i_pred].split(":", 1)[1]
    return resultado


def _recuentos_barrido(variante, n):
    m = pd.read_csv(f"{VARIANTES[variante]['dir_resultados']}/metricas_j48.csv")
    m = m[(m["n"].astype(str) == str(n)) & (m["seed"] == 1)].set_index("clase")
    return {c: tuple(int(m.loc[c, x]) for x in ("tp", "fp", "fn", "tn")) for c in m.index}


def parte_c():
    k = _clave("full")
    objetivo = k[(k["label"] == "BENIGN") & (k["id.orig_h"] == ORIGEN_WEB)]
    print(f"c) conexiones BENIGN con origen {ORIGEN_WEB} en L: {len(objetivo)}")
    filas_pred, filas_comp = [], []
    for variante in VARIANTES:
        for n in [*REJILLA_N, "full"]:
            arff_id = f"{DIR_ID}/{variante}/ddos_{nombre_n(n)}_id.arff"
            _con_id(ruta_arff(n, variante), arff_id)
            r = subprocess.run(comando_filtrado(arff_id), capture_output=True, text=True)
            os.remove(arff_id)
            if not salida_valida(r.stdout):
                raise SystemExit(f"PARADA: salida no valida de FilteredClassifier ({variante}, n={n}):\n{r.stdout[-2000:]}")
            p = parsear_salida(r.stdout)
            weka = {f["clase"]: (f["tp"], f["fp"], f["fn"], f["tn"]) for f in metricas_por_clase(p["clases"], p["matriz"])}
            barrido = _recuentos_barrido(variante, n)
            f1 = {f["clase"]: f["f1"] for f in metricas_por_clase(p["clases"], p["matriz"])}
            coincide = weka == barrido
            filas_comp.append({"variante": variante, "n": n, "recuentos_filtrado": weka, "recuentos_barrido": barrido,
                               "f1_ddos": f1["DDoS"], "coincide": coincide})
            print(f"  {variante} n={n}: F1 DDoS {f1['DDoS']:.6f}; coincide con el barrido: {coincide}", flush=True)
            if not coincide:
                _guardar(pd.DataFrame(filas_comp), "c_comprobacion_f1.csv")
                raise SystemExit(f"PARADA: {variante} n={n}: recuentos {weka} distintos de los del barrido {barrido}")
            pred = predicciones(r.stdout)
            for _, f in objetivo.iterrows():
                filas_pred.append({"variante": variante, "n": n, "fila": int(f["fila"]), "uid_ref": f["uid_ref"],
                                   "destino": f"{f['id.resp_h']}:{f['id.resp_p']}", "ts_ref": f["ts_ref"],
                                   "prediccion": pred[int(f["fila"])]})
    _guardar(pd.DataFrame(filas_comp), "c_comprobacion_f1.csv")
    return objetivo, _guardar(pd.DataFrame(filas_pred), "c_predicciones_172_16_0_1.csv")


# ---------------------------------------------------------------- d) referencias
def regla_oner(texto):
    """Atributo elegido por OneR (primera linea del modelo, 'atributo:')."""
    modelo = texto.split("=== Classifier model (full training set) ===", 1)[1]
    return next(l.strip().rstrip(":") for l in modelo.splitlines() if l.strip().endswith(":"))


def parte_d():
    filas = []
    for variante in VARIANTES:
        dir_res = VARIANTES[variante]["dir_resultados"]
        j48 = pd.read_csv(f"{dir_res}/resumen_f1_j48.csv")
        refs = {r: pd.read_csv(f"{dir_res}/resumen_f1_{r}.csv") for r in ("oner", "zeror")}
        for n in [*map(str, REJILLA_N), "full"]:
            fila = {"variante": variante, "n": n}
            for nombre, t in [("j48", j48), *refs.items()]:
                m = t[(t["n"].astype(str) == n) & (t["clase"] == "DDoS")]
                fila[f"f1_ddos_{nombre}"] = m["f1_media"].iloc[0] if len(m) else np.nan
                fila[f"f1_ddos_{nombre}_desv"] = m["f1_desv"].iloc[0] if len(m) else np.nan
            with open(ruta_salida("oner", n if n == "full" else int(n), 1, variante), encoding="utf-8") as f:
                fila["atributo_oner_s1"] = regla_oner(f.read())
            filas.append(fila)
    return _guardar(pd.DataFrame(filas), "d_referencias_f1_ddos.csv")


if __name__ == "__main__":
    partes = sys.argv[1:] or ["a", "b", "c", "d"]
    for p in partes:
        resultado = {"a": parte_a, "b": parte_b, "c": parte_c, "d": parte_d}[p]()
        print(f"parte {p}: hecha")
