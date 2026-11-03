import os
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

# Ventana y extremos del DDoS (LOIC) del viernes por la tarde de CICIDS2017.
# El CIC documenta el ataque de 15:56 a 16:16 en hora local, que es UTC-3.
IP_ATACANTE = "172.16.0.1"
IP_VICTIMA = "192.168.10.50"
PUERTO_VICTIMA = 80
VENTANA_INICIO = 1499453760  # 2017-07-07 18:56:00 UTC = 15:56 local (UTC-3)
VENTANA_FIN = 1499454960     # 2017-07-07 19:16:00 UTC = 16:16 local (UTC-3)
MARGEN_CONTIGUO = 1800       # 30 min: patron DDoS fuera de ventana pero pegado a ella

# Bot ARES (viernes 10:02-11:02 local): sus victimas siguen reintentando contra
# el servidor de control (205.174.165.73:8080) horas despues de su ventana.
RED_ATACANTE = "205.174.165."  # prefijo de 205.174.165.0/24
VICTIMAS_BOT = ["192.168.10.5", "192.168.10.8", "192.168.10.9", "192.168.10.14", "192.168.10.15"]

DESPLAZAMIENTO_LOCAL_CIC = timezone(timedelta(hours=-3))

ETIQUETA_ATAQUE = "DDoS"
ETIQUETA_EXCLUIDO = "EXCLUIDO"
ETIQUETA_BENIGNA = "BENIGN"

MOTIVO_RED_ATACANTE = "red_atacante"
MOTIVO_BOT_ICMP = "bot_icmp"
MOTIVO_SIN_DATOS = "sin_datos"
MOTIVO_CONTIGUO = "contiguo"


def read_conn_log(path):
    """Lee un conn.log de Zeek (TSV con cabecera de lineas '#') a un DataFrame.

    Los nombres de columna salen de la linea '#fields'; el separador y el valor
    de campo vacio se leen tambien de la cabecera ('#separator', '#unset_field')
    en vez de darlos por supuestos, y ese valor vacio se convierte en NaN."""
    campos = None
    separador = "\t"
    campo_vacio = "-"
    lineas_cabecera = 0

    with open(path, encoding="utf-8") as fichero:
        for linea in fichero:
            if not linea.startswith("#"):
                break

            lineas_cabecera += 1
            partes = linea.rstrip("\n").split(separador)

            if linea.startswith("#separator"):
                # El valor viene escapado en el propio fichero ("\x09" literal)
                separador = linea.rstrip("\n").split(" ", 1)[1].encode().decode("unicode_escape")
            elif linea.startswith("#unset_field"):
                campo_vacio = partes[1]
            elif linea.startswith("#fields"):
                campos = partes[1:]

    if campos is None:
        raise ValueError(f"{path} no tiene linea '#fields': no parece un log de Zeek")

    df = pd.read_csv(
        path,
        sep=separador,
        names=campos,
        skiprows=lineas_cabecera,
        na_values=[campo_vacio],
        low_memory=False,
    )

    # Zeek cierra el fichero con una linea '#close' que cae fuera de la cabecera
    return df[~df[campos[0]].astype(str).str.startswith("#")].reset_index(drop=True)


def label_ddos(df):
    """Anade 'label' (DDoS / EXCLUIDO / BENIGN) y 'motivo' (solo en EXCLUIDO).

    Reglas en orden; la primera que se cumple decide:
    1. Algun extremo en 205.174.165.0/24 -> EXCLUIDO "red_atacante".
    2. ICMP de 172.16.0.1 a una victima del Bot -> EXCLUIDO "bot_icmp".
    3. Patron DDoS (172.16.0.1 -> 192.168.10.50, TCP, puerto 80):
       en ventana y orig_bytes > 0 -> DDoS; en ventana sin datos -> EXCLUIDO
       "sin_datos" (Engelen et al., 2021); fuera de ventana a menos de 1800 s
       de un extremo -> EXCLUIDO "contiguo"; mas lejos -> BENIGN.
    4. Resto -> BENIGN.

    El margen "contiguo" es temporal a proposito: el ataque sigue unos segundos
    tras el fin documentado y su trafico no se distingue por contenido del
    etiquetado como DDoS, asi que solo la hora lo separa del web legitimo."""
    ts = pd.to_numeric(df["ts"], errors="coerce")
    orig_bytes = pd.to_numeric(df["orig_bytes"], errors="coerce")
    puerto_destino = pd.to_numeric(df["id.resp_p"], errors="coerce")

    red_atacante = (
        df["id.orig_h"].astype(str).str.startswith(RED_ATACANTE)
        | df["id.resp_h"].astype(str).str.startswith(RED_ATACANTE)
    )
    bot_icmp = (
        (df["proto"] == "icmp")
        & (df["id.orig_h"] == IP_ATACANTE)
        & df["id.resp_h"].isin(VICTIMAS_BOT)
    )
    patron_ddos = (
        (df["id.orig_h"] == IP_ATACANTE)
        & (df["id.resp_h"] == IP_VICTIMA)
        & (df["proto"] == "tcp")
        & (puerto_destino == PUERTO_VICTIMA)
    )
    en_ventana = ts.between(VENTANA_INICIO, VENTANA_FIN)
    # orig_bytes NaN (campo vacio en el log) no es > 0: cuenta como sin datos
    con_datos = orig_bytes > 0
    contiguo = (ts > VENTANA_INICIO - MARGEN_CONTIGUO) & (ts < VENTANA_FIN + MARGEN_CONTIGUO)

    reglas = [
        (red_atacante, ETIQUETA_EXCLUIDO, MOTIVO_RED_ATACANTE),
        (bot_icmp, ETIQUETA_EXCLUIDO, MOTIVO_BOT_ICMP),
        (patron_ddos & en_ventana & con_datos, ETIQUETA_ATAQUE, ""),
        (patron_ddos & en_ventana, ETIQUETA_EXCLUIDO, MOTIVO_SIN_DATOS),
        (patron_ddos & contiguo, ETIQUETA_EXCLUIDO, MOTIVO_CONTIGUO),
    ]
    condiciones = [c.to_numpy() for c, _, _ in reglas]

    etiquetado = df.copy()
    etiquetado["label"] = np.select(condiciones, [e for _, e, _ in reglas], ETIQUETA_BENIGNA)
    etiquetado["motivo"] = np.select(condiciones, [m for _, _, m in reglas], "")
    return etiquetado


def _a_hora_local(ts):
    return datetime.fromtimestamp(float(ts), DESPLAZAMIENTO_LOCAL_CIC).strftime("%Y-%m-%d %H:%M:%S")


def _recuentos(nombre, etiquetado):
    print(f"=== {nombre}: {len(etiquetado)} conexiones ===")
    for etiqueta, n in etiquetado["label"].value_counts().items():
        print(f"  {etiqueta}: {n} ({n / len(etiquetado) * 100:.2f}%)")
    excluidos = etiquetado[etiquetado["label"] == ETIQUETA_EXCLUIDO]
    for motivo, n in excluidos["motivo"].value_counts().items():
        print(f"    EXCLUIDO/{motivo}: {n}")
    print()


if __name__ == "__main__":
    ficheros = {
        "ddos_ventana": ("data/zeek/ddos_ventana_conn.log", "data/labeled/ddos_ventana_labeled.csv"),
        "benigno_1130_1330": ("data/zeek/benigno_1130_1330_conn.log", "data/labeled/benigno_1130_1330_labeled.csv"),
    }

    etiquetados = {}
    for nombre, (ruta_entrada, ruta_salida) in ficheros.items():
        etiquetado = label_ddos(read_conn_log(ruta_entrada))
        os.makedirs(os.path.dirname(ruta_salida), exist_ok=True)
        etiquetado.to_csv(ruta_salida, index=False)
        etiquetados[nombre] = etiquetado
        _recuentos(nombre, etiquetado)

    _recuentos("SUMA", pd.concat(etiquetados.values(), ignore_index=True))

    ddos = etiquetados["ddos_ventana"]
    red = ddos["motivo"] == MOTIVO_RED_ATACANTE
    ajenas = ddos[red & ~ddos["id.orig_h"].isin(VICTIMAS_BOT)]
    print(f"=== ddos_ventana: conexiones con 205.174.165.x que no salen de las victimas del Bot: {len(ajenas)} ===")
    if len(ajenas):
        vista = ajenas[["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state"]].copy()
        vista.insert(0, "hora_local", ajenas["ts"].map(_a_hora_local))
        print(vista.to_string(index=False))
    print()

    print("=== Comprobaciones ===")
    n_ddos = int((ddos["label"] == ETIQUETA_ATAQUE).sum())
    print(f"  ddos_ventana DDoS = {n_ddos} (esperado 94614): {'OK' if n_ddos == 94614 else 'FALLA'}")
    ben = etiquetados["benigno_1130_1330"]
    web = ben[
        (ben["id.orig_h"] == IP_ATACANTE) & (ben["id.resp_h"] == IP_VICTIMA)
        & (pd.to_numeric(ben["id.resp_p"], errors="coerce") == PUERTO_VICTIMA)
        & (ben["label"] == ETIQUETA_BENIGNA)
    ]
    print(f"  benigno 172.16.0.1 -> 192.168.10.50:80 BENIGN = {len(web)} (esperado 11): "
          f"{'OK' if len(web) == 11 else 'FALLA'}")
