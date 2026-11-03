"""Tests de las metricas y del criterio prerregistrado del apartado 1."""
import math

from scipy import stats

from src.apartado1.metricas import ic_corregido, n_estrella, por_recuentos

# MCC y F1 con un caso calculado a mano: tp=90, fp=10, tn=80, fn=20
m = por_recuentos(90, 10, 80, 20)
esperado = (90 * 80 - 10 * 20) / math.sqrt(100 * 110 * 90 * 100)
assert abs(m["mcc"] - esperado) < 1e-12
assert abs(m["f1_ddos"] - 2 * 90 / (180 + 30)) < 1e-12 and abs(m["f1_benign"] - 2 * 80 / (160 + 30)) < 1e-12
assert abs(m["precision"] - 0.9) < 1e-12 and abs(m["recall"] - 90 / 110) < 1e-12
print("OK: MCC, F1 de las dos clases, precision y exhaustividad")

# Comportamiento de ZeroR (todo DDoS): MCC no definido -> 0; F1 BENIGN = 0
z = por_recuentos(60, 40, 0, 0)
assert z["mcc"] == 0.0 and z["f1_benign"] == 0.0 and z["recall"] == 1.0
# Nunca predice DDoS: precision indefinida
assert math.isnan(por_recuentos(0, 0, 40, 60)["precision"])
print("OK: MCC indefinido vale 0; precision indefinida es NaN")

# IC corregido: var_corr = s2 * (1/100 + 1/9), t con 99 g.l.
valores = [0.9, 1.0] * 50
media, inf, sup = ic_corregido(valores)
s2 = sum((v - 0.95) ** 2 for v in valores) / 99
margen = stats.t.ppf(0.975, 99) * math.sqrt(s2 * (1 / 100 + 1 / 9))
assert abs(media - 0.95) < 1e-12 and abs(inf - (0.95 - margen)) < 1e-12 and abs(sup - (0.95 + margen)) < 1e-12
assert abs(margen - 1.9842 * math.sqrt(s2 * 0.12111)) < 1e-3
try:
    ic_corregido([1.0] * 99)
except ValueError:
    pass
else:
    raise AssertionError("debia fallar con menos de 100 pliegues")
print("OK: IC95 con la correccion de Nadeau y Bengio")

REJILLA = list(range(1, 6))


def ic(limites):
    return {n: (0.0, inf, sup) for n, (inf, sup) in zip(REJILLA, limites)}


BIEN_C = (0.95, 0.99)    # comportamiento que cumple
MAL_C = (0.50, 0.70)     # comportamiento que no cumple
BIEN_X = (0.0, 0.05)     # contexto que cumple
MAL_X = (0.5, 0.60)      # contexto que no cumple

# Se cumple desde n = 3
assert n_estrella(ic([MAL_C, MAL_C, BIEN_C, BIEN_C, BIEN_C]), ic([BIEN_X] * 5), REJILLA)[0] == 3
# Pico aislado en n = 2: no vale, tiene que cumplirse para todos los mayores
assert n_estrella(ic([MAL_C, BIEN_C, MAL_C, BIEN_C, BIEN_C]), ic([BIEN_X] * 5), REJILLA)[0] == 4
# El contexto impide N*: no definido aunque el comportamiento cumpla siempre
r, fallos = n_estrella(ic([BIEN_C] * 5), ic([MAL_X] * 5), REJILLA)
assert r is None and "contexto" in fallos[5][0]
# El contexto solo falla en n = 2: N* = 3
assert n_estrella(ic([BIEN_C] * 5), ic([BIEN_X, MAL_X, BIEN_X, BIEN_X, BIEN_X]), REJILLA)[0] == 3
# Si falla el ultimo n, no definido
assert n_estrella(ic([BIEN_C, BIEN_C, BIEN_C, BIEN_C, MAL_C]), ic([BIEN_X] * 5), REJILLA)[0] is None
# Bordes: lim. inf. = 0,90 cumple; lim. sup. = 0,10 no cumple
assert n_estrella(ic([(0.90, 1.0)] * 5), ic([BIEN_X] * 5), REJILLA)[0] == 1
assert n_estrella(ic([BIEN_C] * 5), ic([(0.0, 0.10)] * 5), REJILLA)[0] is None
print("OK: criterio de N* (desde n, pico aislado, contexto, ultimo n y bordes)")
