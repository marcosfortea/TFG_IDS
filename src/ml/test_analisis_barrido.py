"""Tests del calculo de N* con curvas sinteticas y F1(full) = 1.0."""
import pandas as pd

from src.ml.analisis_barrido import distribucion, n_minimo, n_minimo_media, n_minimo_por_semilla, resumir

REJILLA = list(range(1, 16))


def curva(valores_hasta, resto):
    """F1 por n: los valores dados para n = 1.. y 'resto' de ahi en adelante."""
    return {n: (valores_hasta[n - 1] if n <= len(valores_hasta) else resto) for n in REJILLA}


# 1) Curva monotona: 0.5, 0.7, 0.9, 0.96, ... -> N*(0.95) = 4, N*(0.90) = 3, N*(0.99) = 5
mono = curva([0.5, 0.7, 0.9, 0.96, 0.99], 1.0)
assert n_minimo(mono, 1.0, 0.95, REJILLA) == 4
assert n_minimo(mono, 1.0, 0.90, REJILLA) == 3
assert n_minimo(mono, 1.0, 0.99, REJILLA) == 5
print("OK: caso 1 (curva monotona)")

# 2) Pico aislado: 0.94, 0.96, 0.91, 0.97 en n = 3..6 y >= 0.97 despues; p = 0.95 -> 6, no 4
pico = curva([0.5, 0.8, 0.94, 0.96, 0.91, 0.97], 0.98)
assert n_minimo(pico, 1.0, 0.95, REJILLA) == 6
print("OK: caso 2 (pico aislado) - N* = 6, no 4")

# 3) Curva que nunca alcanza el umbral: N* = "full"
nunca = curva([], 0.90)
assert n_minimo(nunca, 1.0, 0.95, REJILLA) == "full"
# ... y si el ultimo n de la rejilla cae por debajo, tampoco
cae_al_final = {**curva([], 1.0), 15: 0.94}
assert n_minimo(cae_al_final, 1.0, 0.95, REJILLA) == "full"
print("OK: caso 3 (nunca alcanza el umbral) - N* = full")

# Comparacion sin redondear: 0.9499999 no cumple 0.95
assert n_minimo({**curva([], 1.0), 15: 0.9499999}, 1.0, 0.95, REJILLA) == "full"
print("OK: comparacion exacta, sin redondear")


def metricas_sinteticas(curvas_por_semilla):
    """Tabla con el formato de metricas_{clf}.csv (solo la clase DDoS)."""
    filas = []
    for seed, f1 in curvas_por_semilla.items():
        for n, v in [*f1.items(), ("full", 1.0)]:
            filas.append({"clf": "j48", "n": n, "seed": seed, "clase": "DDoS",
                          "precision": v, "recall": v, "f1": v})
    return pd.DataFrame(filas)


# 4) Dos semillas con N* distinto: distribucion correcta
m = metricas_sinteticas({1: mono, 2: pico})
por_semilla = n_minimo_por_semilla(m, 0.95, rejilla=REJILLA)
assert por_semilla == {1: 4, 2: 6}
d = distribucion(list(por_semilla.values()))
assert d["recuento"] == {4: 1, 6: 1} and d["minimo"] == 4 and d["maximo"] == 6 and d["moda"] == 4
d = distribucion([5, "full", 5, 7])
assert d["recuento"] == {5: 2, 7: 1, "full": 1} and d["minimo"] == 5 and d["maximo"] == "full" and d["moda"] == 5
print("OK: caso 4 (dos semillas con N* distinto) - distribucion, minimo, maximo y moda")

# 5) La misma curva en todas las semillas: N* por media == N* de cada semilla
m = metricas_sinteticas({s: pico for s in range(1, 11)})
resumen = resumir(m)
assert set(n_minimo_por_semilla(m, 0.95, rejilla=REJILLA).values()) == {6}
assert n_minimo_media(resumen, 0.95, rejilla=REJILLA) == 6
assert resumen[(resumen.n == 6) & (resumen.clase == "DDoS")]["f1_desv"].iloc[0] == 0.0
print("OK: caso 5 (misma curva en todas las semillas) - mismo N* por media y por semilla")
