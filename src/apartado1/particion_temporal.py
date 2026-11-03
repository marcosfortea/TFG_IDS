"""Apartado 1, e): particion temporal. En cada pcap, la primera mitad en el tiempo
para entrenamiento y la segunda para prueba. ddos_ventana se corta en el punto
medio de la ventana del ataque; benigno_1130_1330, en su punto medio. J48 por
defecto con -t entrenamiento -T prueba, para los 5 conjuntos y N = 1..15 y full.
MCC y matriz de confusion (sin IC: es una sola particion).

Las filas de los ARFF estan alineadas con el CSV de clave (comprobado al
derivarlos), asi que cada mitad se escribe seleccionando lineas del ARFF, sin
tocar sus valores. Los ARFF de cada mitad son temporales.

Uso desde la raiz del repo: python -m src.apartado1.particion_temporal"""
import os
import subprocess
import time

import pandas as pd

from src.apartado1.metricas import por_recuentos
from src.apartado1.modelos_por_n import J48, VALORES_N, nombre_n, ruta_arff
from src.labeling.label_conn import VENTANA_FIN, VENTANA_INICIO
from src.ml.barrido_weka import WEKA_JAR, parsear_salida
from src.ml.config_barrido import CONJUNTOS

DIR = "results/apartado1"
DIR_CRUDO = f"{DIR}/temporal"
DIR_TMP = "data/apartado1/temporal"
CORTE_DDOS = (VENTANA_INICIO + VENTANA_FIN) / 2


def cortes(clave):
    """Instante de corte de cada pcap."""
    benigno = clave[clave["origen"] == "benigno_1130_1330"]["ts_ref"]
    return {"ddos_ventana": CORTE_DDOS, "benigno_1130_1330": (benigno.min() + benigno.max()) / 2}


def indices_mitades(clave):
    """(filas de entrenamiento, filas de prueba, recuentos por pcap, mitad y clase),
    con las filas ordenadas por ts dentro de cada mitad."""
    c = cortes(clave)
    primera = clave["ts_ref"] < clave["origen"].map(c)
    orden = clave.assign(primera=primera).sort_values("ts_ref", kind="stable")
    recuentos = (clave.assign(mitad=primera.map({True: "entrenamiento", False: "prueba"}))
                 .groupby(["origen", "mitad", "label"]).size().rename("conexiones").reset_index())
    return orden.index[orden["primera"]].tolist(), orden.index[~orden["primera"]].tolist(), recuentos, c


def escribir_mitad(lineas_cabecera, lineas_datos, indices, ruta):
    with open(ruta, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lineas_cabecera) + "\n")
        for i in indices:
            f.write(lineas_datos[i] + "\n")


def leer_lineas(ruta):
    with open(ruta, encoding="utf-8") as f:
        lineas = f.read().split("\n")
    i = next(j for j, l in enumerate(lineas) if l.strip().lower() == "@data")
    return lineas[:i + 1], [l for l in lineas[i + 1:] if l.strip()]


if __name__ == "__main__":
    inicio_total = time.perf_counter()
    os.makedirs(DIR_CRUDO, exist_ok=True)
    os.makedirs(DIR_TMP, exist_ok=True)
    clave = pd.read_csv("data/weka/ddos_full_clave.csv")
    entrenamiento, prueba, recuentos, c = indices_mitades(clave)
    recuentos.to_csv(f"{DIR}/e_recuentos_por_mitad.csv", index=False, lineterminator="\n")

    filas = []
    for conjunto in CONJUNTOS:
        for n in VALORES_N:
            salida = f"{DIR_CRUDO}/{conjunto}_{nombre_n(n)}_j48.txt"
            if not os.path.exists(salida):
                cabecera, datos = leer_lineas(ruta_arff(conjunto, n))
                if len(datos) != len(clave):
                    raise SystemExit(f"PARADA: {conjunto} n={n}: {len(datos)} filas y la clave tiene {len(clave)}")
                t, p = f"{DIR_TMP}/ent.arff", f"{DIR_TMP}/pru.arff"
                escribir_mitad(cabecera, datos, entrenamiento, t)
                escribir_mitad(cabecera, datos, prueba, p)
                inicio = time.perf_counter()
                r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-Xmx4g", "-cp", WEKA_JAR, J48,
                                    "-t", t, "-T", p, "-v"], capture_output=True, text=True)
                duracion = round(time.perf_counter() - inicio, 1)
                if "Error on test data" not in r.stdout or "Confusion Matrix" not in r.stdout or "Weka exception" in r.stdout:
                    raise SystemExit(f"PARADA: salida no valida {conjunto} n={n}:\n{r.stdout[:1500]}\n{r.stderr[:1500]}")
                with open(salida, "w", encoding="utf-8", newline="\n") as f:
                    f.write(r.stdout)
                print(f"{conjunto} n={n}: {duracion} s", flush=True)
            with open(salida, encoding="utf-8") as f:
                par = parsear_salida(f.read())
            if par["clases"] != ["BENIGN", "DDoS"] or par["total"] != len(prueba):
                raise SystemExit(f"PARADA: {conjunto} n={n}: clases {par['clases']}, total {par['total']}; prueba {len(prueba)}")
            (tn, fp), (fn, tp) = par["matriz"]
            filas.append({"conjunto": conjunto, "n": n, **por_recuentos(tp, fp, tn, fn), "tp": tp, "fp": fp, "tn": tn, "fn": fn})
    for f in (f"{DIR_TMP}/ent.arff", f"{DIR_TMP}/pru.arff"):
        if os.path.exists(f):
            os.remove(f)
    tabla = pd.DataFrame(filas)
    tabla.to_csv(f"{DIR}/e_particion_temporal.csv", index=False, lineterminator="\n")

    lineas = ["e) PARTICION TEMPORAL (J48 por defecto; entrenamiento = primera mitad, prueba = segunda)",
              f"   Cortes: ddos_ventana en {c['ddos_ventana']:.0f} (punto medio de la ventana del ataque); "
              f"benigno_1130_1330 en {c['benigno_1130_1330']:.6f} (punto medio del bloque)",
              "   Recuentos por mitad:", recuentos.to_string(index=False),
              f"   Total: entrenamiento {len(entrenamiento)}, prueba {len(prueba)}", ""]
    for conjunto in CONJUNTOS:
        lineas.append(f"--- {conjunto}")
        lineas.append("   n    | MCC     | F1 DDoS  | F1 BENIGN | TP / FP / TN / FN")
        for _, f in tabla[tabla["conjunto"] == conjunto].iterrows():
            lineas.append(f"   {str(f['n']):4s} | {f['mcc']:.4f}  | {f['f1_ddos']:.6f} | {f['f1_benign']:.6f}  | {f['tp']} / {f['fp']} / {f['tn']} / {f['fn']}")
        lineas.append("")
    lineas.append(f"Tiempo: {round(time.perf_counter() - inicio_total, 1)} s")
    open(f"{DIR}/resumen_e.txt", "w", encoding="utf-8", newline="\n").write("\n".join(lineas) + "\n")
    print("\n".join(lineas))
