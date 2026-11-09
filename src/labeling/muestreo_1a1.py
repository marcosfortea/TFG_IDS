"""Muestreo 1:1 de Fase 2: todas las conexiones "legitimo" mas una muestra
aleatoria del mismo tamano de "ataque" (decision de Direccion, 07/11/2026;
ver docs/bitacora.md). Descarta "excluido_contiguo", "sin_datos" y "otro"."""
import pandas as pd

from src.labeling.label_fase2 import CLASE_ATAQUE, CLASE_LEGITIMO


def muestreo_1a1(df_etiquetado, semilla=42):
    """df_etiquetado: salida de label_fase2(). Devuelve un DataFrame con todas
    las filas "legitimo" y una muestra sin reemplazo, del mismo tamano, de las
    "ataque" (semilla fija). Si hay menos "ataque" que "legitimo" (no deberia
    pasar), usa todas las de "ataque" disponibles y avisa por print."""
    legitimo = df_etiquetado[df_etiquetado["clase"] == CLASE_LEGITIMO]
    ataque = df_etiquetado[df_etiquetado["clase"] == CLASE_ATAQUE]

    n = len(legitimo)
    if len(ataque) < n:
        print(f"AVISO: solo hay {len(ataque)} filas de ataque, menos que las {n} de legitimo; se usan todas")
        n = len(ataque)

    muestra_ataque = ataque.sample(n=n, random_state=semilla)
    return pd.concat([legitimo, muestra_ataque]).sort_index()
