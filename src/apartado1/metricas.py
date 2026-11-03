"""Metricas del apartado 1, segun el prerregistro de config_barrido.py.

Todas se calculan desde los recuentos TP/FP/TN/FN con DDoS como clase positiva."""
import math

import numpy as np
from scipy import stats

from src.ml.config_barrido import (
    CONFIANZA_IC, FACTOR_NADEAU_BENGIO, GRADOS_LIBERTAD_IC, MCC_CONTEXTO_MAX, REJILLA_N, TAU,
)


def por_recuentos(tp, fp, tn, fn):
    """MCC (0 si no esta definido), F1 de DDoS y de BENIGN, precision y
    exhaustividad de DDoS. Precision o F1 indefinidos valen NaN."""
    denominador = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = (tp * tn - fp * fn) / math.sqrt(denominador) if denominador else 0.0
    return {
        "mcc": mcc,
        "f1_ddos": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else math.nan,
        "f1_benign": 2 * tn / (2 * tn + fp + fn) if 2 * tn + fp + fn else math.nan,
        "precision": tp / (tp + fp) if tp + fp else math.nan,
        "recall": tp / (tp + fn) if tp + fn else math.nan,
    }


def ic_corregido(valores):
    """(media, limite inferior, limite superior) del IC95 con la t de remuestreo
    corregida de Nadeau y Bengio (2003) sobre los pliegues de la 10x10."""
    valores = np.asarray(valores, dtype=float)
    if len(valores) != GRADOS_LIBERTAD_IC + 1:
        raise ValueError(f"se esperaban {GRADOS_LIBERTAD_IC + 1} pliegues, hay {len(valores)}")
    media = float(valores.mean())
    margen = stats.t.ppf(0.5 + CONFIANZA_IC / 2, GRADOS_LIBERTAD_IC) * math.sqrt(
        valores.var(ddof=1) * FACTOR_NADEAU_BENGIO)
    return media, media - margen, media + margen


def n_estrella(ic_comportamiento, ic_contexto, rejilla=REJILLA_N, tau=TAU, maximo_contexto=MCC_CONTEXTO_MAX):
    """Criterio prerregistrado. ic_*: {n: (media, lim_inf, lim_sup)}.

    Devuelve (N* o None, {n: lista de condiciones incumplidas}). N* es el menor
    n de la rejilla tal que, para ese n y todos los mayores, lim_inf del
    comportamiento >= tau y lim_sup del contexto < maximo_contexto."""
    incumplidas = {}
    for n in rejilla:
        fallos = []
        if not ic_comportamiento[n][1] >= tau:
            fallos.append(f"comportamiento: lim. inf. {ic_comportamiento[n][1]:.4f} < {tau}")
        if not ic_contexto[n][2] < maximo_contexto:
            fallos.append(f"contexto: lim. sup. {ic_contexto[n][2]:.4f} >= {maximo_contexto}")
        incumplidas[n] = fallos
    resultado = None
    for n in sorted(rejilla, reverse=True):
        if incumplidas[n]:
            break
        resultado = n
    return resultado, incumplidas
