import os
import tempfile

import pandas as pd

from src.labeling.label_conn import (
    MARGEN_CONTIGUO, VENTANA_FIN, VENTANA_INICIO, label_ddos, read_conn_log,
)

# conn.log sintetico con la misma cabecera que Zeek 9.0.0 y un caso por linea.
# Columnas: ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service
#           duration orig_bytes resp_bytes conn_state
DENTRO = VENTANA_INICIO + 60      # dentro de la ventana de ataque
ANTES = VENTANA_INICIO - 600      # 10 minutos antes de la ventana
DESPUES = VENTANA_FIN + 300       # 5 minutos despues del fin documentado
LEJOS = VENTANA_FIN + 3600        # 1 hora despues: fuera del margen contiguo

CABECERA = "\n".join([
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tconn",
    "#open\t2026-09-28-19-30-50",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state",
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring",
])


def _ddos(ts, uid):
    """Conexion con el patron DDoS completo (con datos) en el instante ts."""
    return f"{ts}\t{uid}\t172.16.0.1\t50100\t192.168.10.50\t80\ttcp\thttp\t0.5\t250\t400\tRSTO"


FILAS = [
    # 1) Ataque: atacante -> victima:80, dentro de ventana, con datos
    f"{DENTRO}.100000\tCataque0000000001\t172.16.0.1\t50001\t192.168.10.50\t80\ttcp\thttp\t0.5\t250\t400\tSF",
    # 2) Patron de ataque 10 min ANTES de la ventana -> EXCLUIDO contiguo
    f"{ANTES}.200000\tCantes00000000002\t172.16.0.1\t50002\t192.168.10.50\t80\ttcp\thttp\t0.4\t250\t400\tSF",
    # 3) Coincide con el ataque pero sin datos (orig_bytes = 0) -> EXCLUIDO sin_datos
    f"{DENTRO}.300000\tCsinbytes0000003\t172.16.0.1\t50003\t192.168.10.50\t80\ttcp\t-\t-\t0\t0\tS0",
    # 4) Trafico benigno normal entre otras maquinas -> BENIGN
    f"{DENTRO}.400000\tCbenigna00000004\t192.168.10.14\t54676\t192.168.10.3\t53\tudp\tdns\t0.02\t68\t100\tSF",
    # 5) Coincide con el ataque pero orig_bytes vacio ("-") -> EXCLUIDO sin_datos
    f"{DENTRO}.500000\tCguion0000000005\t172.16.0.1\t50005\t192.168.10.50\t80\ttcp\t-\t-\t-\t-\tS0",
    # 6) IP que CONTIENE la del atacante como subcadena (172.16.0.1 en 172.16.0.10):
    #    con comparacion exacta debe salir BENIGN, con busqueda de subcadena saldria DDoS
    f"{DENTRO}.600000\tCsubcadena000006\t172.16.0.10\t50006\t192.168.10.50\t80\ttcp\thttp\t0.3\t250\t400\tSF",
    # 7) Atacante y victima dentro de ventana pero a otro puerto -> BENIGN
    f"{DENTRO}.700000\tCotropuerto00007\t172.16.0.1\t50007\t192.168.10.50\t443\ttcp\tssl\t0.3\t250\t400\tSF",
    # 8) Patron de ataque 5 min DESPUES del fin documentado -> EXCLUIDO contiguo.
    #    Es el caso real: en el log de CICIDS2017 el ataque sigue hasta las
    #    16:24:40, 8 minutos despues del fin que documenta el CIC (16:16).
    f"{DESPUES}.800000\tCdespues00000008\t172.16.0.1\t50008\t192.168.10.50\t80\ttcp\thttp\t0.5\t250\t400\tRSTO",
    # 9) Victima del Bot reintentando contra su servidor de control -> red_atacante
    f"{LEJOS}.000000\tCbotcc0000000009\t192.168.10.5\t49152\t205.174.165.73\t8080\ttcp\t-\t-\t-\t-\tREJ",
    # 10) 205.174.165.x como ORIGEN, hacia una maquina que no es del Bot -> red_atacante
    f"{LEJOS}.000000\tCredorigen000010\t205.174.165.80\t40000\t192.168.10.3\t443\ttcp\tssl\t0.3\t250\t400\tSF",
    # 11) 205.174.166.x queda fuera del /24 -> BENIGN
    f"{LEJOS}.000000\tCotrared00000011\t192.168.10.5\t49153\t205.174.166.73\t8080\ttcp\t-\t-\t-\t-\tREJ",
    # 12) ICMP 172.16.0.1 -> victima del Bot (tipo 3 codigo 1) -> bot_icmp
    f"{DESPUES}.000000\tCboticmp00000012\t172.16.0.1\t3\t192.168.10.8\t1\ticmp\t-\t-\t-\t-\tOTH",
    # 13) ICMP 172.16.0.1 -> victima del DDoS (no del Bot) -> BENIGN
    f"{DESPUES}.000000\tCicmpddos0000013\t172.16.0.1\t3\t192.168.10.50\t1\ticmp\t-\t-\t-\t-\tOTH",
    # 14) Mismos extremos y puerto que el DDoS pero UDP -> BENIGN (el patron exige TCP)
    f"{DENTRO}.000000\tCudp000000000014\t172.16.0.1\t50014\t192.168.10.50\t80\tudp\t-\t0.1\t250\t0\tS0",
    # 15-18) Borde del margen contiguo (estricto: a MENOS de 1800 s)
    _ddos(f"{VENTANA_FIN + MARGEN_CONTIGUO - 1}.999999", "Cfin1799000000015"),
    _ddos(f"{VENTANA_FIN + MARGEN_CONTIGUO}.000000", "Cfin1800000000016"),
    _ddos(f"{VENTANA_INICIO - MARGEN_CONTIGUO + 1}.000000", "Cini1799000000017"),
    _ddos(f"{VENTANA_INICIO - MARGEN_CONTIGUO}.000000", "Cini1800000000018"),
    # 19) Patron DDoS a 1 hora del fin -> BENIGN (web legitimo desde el exterior)
    _ddos(f"{LEJOS}.000000", "Clejos0000000019"),
    # 20) Justo en el fin documentado: la ventana es cerrada -> DDoS
    _ddos(f"{VENTANA_FIN}.000000", "Cfinexacto000020"),
]

ESPERADO = {
    "Cataque0000000001": ("DDoS", ""),
    "Cantes00000000002": ("EXCLUIDO", "contiguo"),
    "Csinbytes0000003": ("EXCLUIDO", "sin_datos"),
    "Cbenigna00000004": ("BENIGN", ""),
    "Cguion0000000005": ("EXCLUIDO", "sin_datos"),
    "Csubcadena000006": ("BENIGN", ""),
    "Cotropuerto00007": ("BENIGN", ""),
    "Cdespues00000008": ("EXCLUIDO", "contiguo"),
    "Cbotcc0000000009": ("EXCLUIDO", "red_atacante"),
    "Credorigen000010": ("EXCLUIDO", "red_atacante"),
    "Cotrared00000011": ("BENIGN", ""),
    "Cboticmp00000012": ("EXCLUIDO", "bot_icmp"),
    "Cicmpddos0000013": ("BENIGN", ""),
    "Cudp000000000014": ("BENIGN", ""),
    "Cfin1799000000015": ("EXCLUIDO", "contiguo"),
    "Cfin1800000000016": ("BENIGN", ""),
    "Cini1799000000017": ("EXCLUIDO", "contiguo"),
    "Cini1800000000018": ("BENIGN", ""),
    "Clejos0000000019": ("BENIGN", ""),
    "Cfinexacto000020": ("DDoS", ""),
}

CIERRE = "#close\t2026-09-28-19-31-00"

fd, ruta = tempfile.mkstemp(suffix=".log")
os.close(fd)
try:
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(CABECERA + "\n" + "\n".join(FILAS) + "\n" + CIERRE + "\n")

    df = read_conn_log(ruta)

    # El parser descarta cabecera y linea '#close', y deja solo las filas de datos
    assert len(df) == len(FILAS), f"se esperaban {len(FILAS)} filas, se leyeron {len(df)}"
    assert list(df.columns)[:6] == ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]

    # El campo vacio "-" se convierte en NaN
    assert pd.isna(df.loc[4, "orig_bytes"]), "orig_bytes '-' debe leerse como NaN"
    assert pd.isna(df.loc[2, "service"]), "service '-' debe leerse como NaN"

    etiquetado = label_ddos(df)
    obtenido = dict(zip(etiquetado["uid"], zip(etiquetado["label"], etiquetado["motivo"])))

    errores = {uid: (obtenido[uid], esperado) for uid, esperado in ESPERADO.items() if obtenido[uid] != esperado}
    assert not errores, f"(obtenido, esperado): {errores}"

    # label_ddos no debe modificar el DataFrame de entrada
    assert "label" not in df.columns and "motivo" not in df.columns

    recuento = etiquetado["label"].value_counts().to_dict()
    print("OK: read_conn_log parsea cabecera, '#close' y '-' -> NaN")
    print(f"OK: {len(ESPERADO)} casos de label_ddos (reglas, orden y borde de {MARGEN_CONTIGUO} s)")
    print(f"OK: recuento sobre el log sintetico = {recuento}")
finally:
    os.remove(ruta)
