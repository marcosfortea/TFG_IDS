"""Arbol J48 construido con todos los datos ("Classifier model (full training
set)") de la salida de cada n con semilla 1.

Escribe results/barrido/arboles_j48/ddos_{n}.txt y
results/barrido/arboles_j48.csv (n, hojas, tamano, atributos), donde
atributos son los que aparecen en el arbol y cuantos nodos de decision usan
cada uno.

Uso desde la raiz del repo: python -m src.ml.arboles_j48"""
import csv
import os
import re
from collections import Counter

from src.ml.barrido_weka import ruta_salida
from src.ml.config_barrido import REJILLA_N

DIR = "results/barrido/arboles_j48"
SEMILLA = 1


def extraer_arbol(texto):
    """(arbol, hojas, tamano) del modelo J48 impreso; ValueError si no esta."""
    m = re.search(r"J48 (?:pruned|unpruned) tree\n-+\n(.*?)\n\s*Number of Leaves\s*:\s*(\d+)\s*\n\s*Size of the tree\s*:\s*(\d+)",
                  texto, re.S)
    if not m:
        raise ValueError("la salida no incluye el modelo J48")
    return m.group(1).strip("\n"), int(m.group(2)), int(m.group(3))


def nodos_por_atributo(arbol):
    """Numero de nodos de decision de cada atributo. Las ramas de un mismo nodo
    (p. ej. 'x <= 5' y 'x > 5', o 'proto = tcp', 'proto = udp'...) estan a la
    misma profundidad y seguidas, sin una linea menos profunda entre ellas."""
    nodos = Counter()
    abiertos = {}  # profundidad -> atributo del nodo abierto a esa profundidad
    for linea in arbol.splitlines():
        if not linea.strip():
            continue
        profundidad = linea.count("|   ")
        condicion = linea.replace("|   ", "").strip()
        atributo = re.match(r"(\S+)\s*(<=|>|=|!=)", condicion).group(1)
        for p in [p for p in abiertos if p > profundidad]:
            del abiertos[p]
        if abiertos.get(profundidad) != atributo:
            nodos[atributo] += 1
            abiertos[profundidad] = atributo
    return nodos


if __name__ == "__main__":
    os.makedirs(DIR, exist_ok=True)
    filas = []
    for n in [*REJILLA_N, "full"]:
        with open(ruta_salida("j48", n, SEMILLA), encoding="utf-8") as f:
            arbol, hojas, tamano = extraer_arbol(f.read())
        nombre = "full" if n == "full" else f"n{n}"
        with open(f"{DIR}/ddos_{nombre}.txt", "w", encoding="utf-8", newline="\n") as f:
            f.write(arbol + f"\n\nNumber of Leaves  : {hojas}\nSize of the tree : {tamano}\n")
        nodos = nodos_por_atributo(arbol)
        atributos = ";".join(f"{a}:{c}" for a, c in sorted(nodos.items(), key=lambda kv: (-kv[1], kv[0])))
        filas.append({"n": n, "hojas": hojas, "tamano": tamano, "atributos": atributos})
        print(f"n={n}: hojas={hojas} tamano={tamano} atributos={atributos}")
    with open("results/barrido/arboles_j48.csv", "w", encoding="utf-8", newline="") as f:
        escritor = csv.DictWriter(f, fieldnames=["n", "hojas", "tamano", "atributos"], lineterminator="\n")
        escritor.writeheader()
        escritor.writerows(filas)
