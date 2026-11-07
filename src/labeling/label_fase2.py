"""Etiquetado de Fase 2 (laboratorio GNS3): por papel de nodo, con la ventana
real de ataque calculada desde los propios datos, no desde la hora anotada a
mano (decision de Direccion, 07/11/2026; ver docs/bitacora.md).

A diferencia de label_conn.py (Fase 1, CICIDS2017), aqui no hay IPs fijas: se
pasan por parametro, una por ejecucion."""
import numpy as np
import pandas as pd

CLASE_ATAQUE = "ataque"
CLASE_LEGITIMO = "legitimo"
CLASE_SIN_DATOS = "sin_datos"
CLASE_OTRO = "otro"


def label_fase2(df, atacante_ip, legitimo_ip):
    """Anade 'clase' (ataque / legitimo / sin_datos / otro).

    La ventana real [inicio_real, fin_real] es el ts minimo y maximo de las
    conexiones del propio atacante_ip (ya no se pasa por parametro). Reglas
    en orden; la primera que se cumple decide, por id.orig_h:
    a. legitimo_ip -> "legitimo" (siempre).
    b. atacante_ip, orig_bytes > 0 -> "ataque".
    c. atacante_ip, orig_bytes == 0 o vacio -> "sin_datos".
    d. cualquier otro id.orig_h -> "otro".

    Por construccion, toda conexion del atacante cae dentro de su propia
    ventana real: ya no existe la clase "excluido_contiguo"."""
    orig_bytes = pd.to_numeric(df["orig_bytes"], errors="coerce")

    es_legitimo = df["id.orig_h"] == legitimo_ip
    es_atacante = df["id.orig_h"] == atacante_ip
    con_datos = orig_bytes > 0  # NaN (campo vacio) no es > 0: cuenta como sin datos

    reglas = [
        (es_legitimo, CLASE_LEGITIMO),
        (es_atacante & con_datos, CLASE_ATAQUE),
        (es_atacante, CLASE_SIN_DATOS),
    ]
    condiciones = [c.to_numpy() for c, _ in reglas]

    etiquetado = df.copy()
    etiquetado["clase"] = np.select(condiciones, [e for _, e in reglas], CLASE_OTRO)
    return etiquetado


def ventana_real(df_etiquetado, atacante_ip):
    """ts minimo y maximo de las conexiones de atacante_ip en df_etiquetado."""
    ts = pd.to_numeric(df_etiquetado["ts"], errors="coerce")
    atacante = ts[df_etiquetado["id.orig_h"] == atacante_ip]
    return atacante.min(), atacante.max()


def resumen_fase2(df_etiquetado, atacante_ip, inicio_anotado, fin_anotado, umbral_alarma=30):
    """Ventana real (de los datos) frente a la ventana anotada a mano:
    alarma si |inicio_real - inicio_anotado| > umbral_alarma o
    |fin_real - fin_anotado| > umbral_alarma s (posible fallo de montaje o de
    anotacion; revisar la ejecucion antes de usarla).

    Devuelve un dict: "inicio_real", "fin_real", "desfase_inicio_s",
    "desfase_fin_s", "alarma" (bool)."""
    inicio_real, fin_real = ventana_real(df_etiquetado, atacante_ip)
    desfase_inicio = inicio_real - inicio_anotado
    desfase_fin = fin_real - fin_anotado

    return {
        "inicio_real": inicio_real,
        "fin_real": fin_real,
        "desfase_inicio_s": desfase_inicio,
        "desfase_fin_s": desfase_fin,
        "alarma": abs(desfase_inicio) > umbral_alarma or abs(desfase_fin) > umbral_alarma,
    }
