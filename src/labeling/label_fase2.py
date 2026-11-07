"""Etiquetado de Fase 2 (laboratorio GNS3): por papel de nodo, no por margen
temporal fijo (decision de Direccion, 07/11/2026; ver docs/bitacora.md).

A diferencia de label_conn.py (Fase 1, CICIDS2017), aqui no hay IPs ni
ventana fijas: se pasan por parametro, una por ejecucion."""
import numpy as np
import pandas as pd

CLASE_ATAQUE = "ataque"
CLASE_LEGITIMO = "legitimo"
CLASE_SIN_DATOS = "sin_datos"
CLASE_EXCLUIDO_CONTIGUO = "excluido_contiguo"
CLASE_OTRO = "otro"


def label_fase2(df, atacante_ip, legitimo_ip, inicio_real, fin_real):
    """Anade 'clase' (ataque / legitimo / sin_datos / excluido_contiguo / otro).

    Reglas en orden; la primera que se cumple decide, por id.orig_h:
    a. legitimo_ip -> "legitimo" (siempre, dentro o fuera de [inicio_real, fin_real]).
    b. atacante_ip:
       - ts en [inicio_real, fin_real] (cerrado) y orig_bytes > 0 -> "ataque".
       - ts en [inicio_real, fin_real] y orig_bytes == 0 o vacio -> "sin_datos".
       - ts fuera de [inicio_real, fin_real], a cualquier distancia -> "excluido_contiguo"
         (nunca "legitimo": en el escenario el nodo atacante solo ejecuta LOIC).
    c. cualquier otro id.orig_h -> "otro"."""
    ts = pd.to_numeric(df["ts"], errors="coerce")
    orig_bytes = pd.to_numeric(df["orig_bytes"], errors="coerce")

    es_legitimo = df["id.orig_h"] == legitimo_ip
    es_atacante = df["id.orig_h"] == atacante_ip
    en_ventana = ts.between(inicio_real, fin_real)
    con_datos = orig_bytes > 0  # NaN (campo vacio) no es > 0: cuenta como sin datos

    reglas = [
        (es_legitimo, CLASE_LEGITIMO),
        (es_atacante & en_ventana & con_datos, CLASE_ATAQUE),
        (es_atacante & en_ventana, CLASE_SIN_DATOS),
        (es_atacante, CLASE_EXCLUIDO_CONTIGUO),
    ]
    condiciones = [c.to_numpy() for c, _ in reglas]

    etiquetado = df.copy()
    etiquetado["clase"] = np.select(condiciones, [e for _, e in reglas], CLASE_OTRO)
    return etiquetado


def resumen_fase2(df_etiquetado, atacante_ip, inicio_real, fin_real, umbral_alarma=10):
    """A partir de un DataFrame ya etiquetado con label_fase2: numero de filas
    "excluido_contiguo" y, de esas, las que estan a mas de umbral_alarma s de
    inicio_real o fin_real ("alarma": posible fallo del montaje, no simple
    cola de LOIC; revisar la ejecucion antes de usarla).

    Devuelve un dict: "n_excluido_contiguo" y "alarma" (columnas id.orig_h,
    ts, distancia_s; vacio si ninguna fila supera el umbral)."""
    ts = pd.to_numeric(df_etiquetado["ts"], errors="coerce")
    contiguo = df_etiquetado[df_etiquetado["clase"] == CLASE_EXCLUIDO_CONTIGUO]

    distancia = np.where(ts[contiguo.index] < inicio_real, inicio_real - ts[contiguo.index], ts[contiguo.index] - fin_real)
    alarma = contiguo[["id.orig_h", "ts"]].assign(distancia_s=distancia)
    alarma = alarma[alarma["distancia_s"] > umbral_alarma].sort_values("distancia_s", ascending=False)

    return {"n_excluido_contiguo": len(contiguo), "alarma": alarma}
