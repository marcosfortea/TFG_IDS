"""Tests del parser de salidas de Weka con una salida real de cada clasificador
(n = 4, semilla 1, ARFF del barrido del DDoS)."""
import math
import os

from src.ml.barrido_weka import metricas_por_clase, parsear_salida, ruta_arff, ruta_salida, salida_valida

DIR = os.path.join(os.path.dirname(__file__), "fixtures_weka")
ESPERADO = {  # matriz de confusion de cada salida real (filas = clase real)
    "j48": [[59734, 1], [3, 94611]],
    "rf": [[59734, 1], [0, 94614]],
    "part": [[59734, 1], [3, 94611]],
}

for clf, matriz in ESPERADO.items():
    with open(os.path.join(DIR, f"ddos_n4_{clf}_s1.txt"), encoding="utf-8") as f:
        texto = f.read()
    assert salida_valida(texto), clf
    p = parsear_salida(texto)
    assert p["clases"] == ["BENIGN", "DDoS"], (clf, p["clases"])
    assert p["matriz"] == matriz, (clf, p["matriz"])
    assert p["total"] == sum(map(sum, p["matriz"])) == 154349, clf

    for fila in metricas_por_clase(p["clases"], p["matriz"]):
        impreso = p["impreso"][fila["clase"]]
        calculado = tuple(round(fila[k], 3) for k in ("precision", "recall", "f1"))
        assert calculado == impreso, (clf, fila["clase"], calculado, impreso)
        assert fila["tp"] + fila["fp"] + fila["fn"] + fila["tn"] == p["total"]
    print(f"OK: {clf} - matriz {matriz}, F1 calculado = impreso a 3 decimales")

# Metricas indefinidas: una clase que nunca se predice tiene precision NaN
m = metricas_por_clase(["A", "B"], [[5, 0], [3, 0]])
assert math.isnan(m[1]["precision"]) and m[1]["recall"] == 0.0 and math.isnan(m[1]["f1"])
print("OK: metrica indefinida (division por 0) -> NaN")

# Validacion por contenido: Weka devuelve 0 aunque falle
assert not salida_valida("Weka exception: Illegal options: -i\n\nGeneral options: ...")
assert not salida_valida("=== Stratified cross-validation ===\n(sin matriz)")
print("OK: salida_valida rechaza excepciones y salidas incompletas")

# Rutas: full usa ddos_full.arff, como el constructor
assert ruta_arff("full") == "data/weka/ddos_full.arff" and ruta_arff(4) == "data/weka/ddos_n4.arff"
assert ruta_salida("j48", "full", 3) == "results/barrido/ddos_full_j48_s3.txt"
print("OK: rutas de ARFF y salida")
