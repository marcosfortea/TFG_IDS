"""ARFF de los conjuntos de atributos del apartado 1, derivados con el filtro
RemoveByName de Weka (src/ml/variantes.py) a partir de los ARFF de 10
caracteristicas ya validados, y comprobados igual que la variante sin_ipbytes.
todo_8 y todo_10 ya existen.

Uso desde la raiz del repo: python -m src.apartado1.conjuntos"""
import time

from src.ml.config_barrido import CONJUNTOS, REJILLA_N
from src.ml.variantes import ATRIBUTOS_ORIGINALES, TOTALES_ESPERADOS, comprobar, derivar, sha256

NUEVOS = ["comportamiento", "contexto_8", "contexto_10"]


def excluidas(conjunto):
    return [a for a in ATRIBUTOS_ORIGINALES if a != "class" and a not in CONJUNTOS[conjunto]["atributos"]]


def nombre_n(n):
    return "full" if n == "full" else f"n{n}"


if __name__ == "__main__":
    inicio = time.perf_counter()
    for conjunto in NUEVOS:
        for n in [*REJILLA_N, "full"]:
            original = f"data/weka/ddos_{nombre_n(n)}.arff"
            derivado = f"{CONJUNTOS[conjunto]['dir_arff']}/ddos_{nombre_n(n)}.arff"
            derivar(original, derivado, excluidas(conjunto))
            r = comprobar(derivado, original, f"data/weka/ddos_{nombre_n(n)}_clave.csv", excluidas(conjunto), TOTALES_ESPERADOS)
            print(f"{derivado}: {r['atributos']} atributos + clase, {r['instancias']} instancias sha256={sha256(derivado)}", flush=True)
    print(f"Tiempo: {round(time.perf_counter() - inicio, 1)} s")
