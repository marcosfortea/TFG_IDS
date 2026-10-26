"""Exclusiones adicionales del barrido (D2 y D3), calculadas una vez sobre la
referencia. No modifica los CSV etiquetados: escribe
data/labeled/exclusiones_adicionales.csv (origen, uid_ref, motivo).

Se ejecuta desde la raiz del repo: python -m src.ml.exclusiones"""
import os

import pandas as pd
from scapy.utils import RawPcapReader

from src.capture.pcap_truncator import _clave_conn, _extraer
from src.ml.config_barrido import KERBEROS_FRAGMENTADAS, NO_TCP_UDP, PCAPS
from src.validation.validate_truncator import _fragmento_inicial

RUTA_EXCLUSIONES = "data/labeled/exclusiones_adicionales.csv"
MOTIVO_FRAGMENTACION = "fragmentacion_ip"
MOTIVO_NO_TRUNCABLE = "no_truncable"


def tuplas_fragmentadas(ruta_pcap):
    """5-tuplas (clave del truncador) con algun datagrama IPv4 fragmentado en el
    pcap: las que tienen un fragmento inicial (MF = 1, offset 0) TCP/UDP."""
    fragmentadas = set()
    with RawPcapReader(ruta_pcap) as lector:
        for raw, _ in lector:
            _, clave = _extraer(raw)
            if clave is not None and _fragmento_inicial(raw):
                fragmentadas.add(clave)
    return fragmentadas


def calcular_exclusiones(ref, origen, fragmentadas, kerberos=KERBEROS_FRAGMENTADAS, no_tcp_udp=NO_TCP_UDP):
    """Filas (origen, uid_ref, motivo) a excluir de la referencia ref (un CSV
    etiquetado) segun D2 (kerberos) y D3 (no_tcp_udp)."""
    if kerberos not in ("excluir", "tolerancia"):
        raise ValueError(f"KERBEROS_FRAGMENTADAS desconocido: {kerberos}")
    if no_tcp_udp not in ("excluir", "mantener"):
        raise ValueError(f"NO_TCP_UDP desconocido: {no_tcp_udp}")

    filas = []
    if kerberos == "excluir":
        udp = ref[ref["proto"] == "udp"]
        for uid, h1, p1, h2, p2 in zip(udp["uid"], udp["id.orig_h"], udp["id.orig_p"], udp["id.resp_h"], udp["id.resp_p"]):
            if _clave_conn("udp", h1, p1, h2, p2) in fragmentadas:
                filas.append((origen, uid, MOTIVO_FRAGMENTACION))
    if no_tcp_udp == "excluir":
        otras = ref[~ref["proto"].isin(["tcp", "udp"]) & (ref["label"] != "EXCLUIDO")]
        filas += [(origen, uid, MOTIVO_NO_TRUNCABLE) for uid in otras["uid"]]
    return pd.DataFrame(filas, columns=["origen", "uid_ref", "motivo"])


if __name__ == "__main__":
    partes = []
    for pcap in PCAPS:
        ref = pd.read_csv(f"data/labeled/{pcap}_labeled.csv", low_memory=False)
        excl = calcular_exclusiones(ref, pcap, tuplas_fragmentadas(f"data/pcaps/{pcap}.pcap"))
        etiquetas = excl.merge(ref[["uid", "label"]], left_on="uid_ref", right_on="uid")
        print(f"{pcap}: {len(excl)} exclusiones")
        print(pd.crosstab(etiquetas["motivo"], etiquetas["label"]).to_string())
        if (etiquetas["label"] == "DDoS").any():
            raise SystemExit(f"PARADA: {pcap} tiene conexiones DDoS entre las exclusiones")
        partes.append(excl)

    exclusiones = pd.concat(partes, ignore_index=True)
    os.makedirs(os.path.dirname(RUTA_EXCLUSIONES), exist_ok=True)
    exclusiones.to_csv(RUTA_EXCLUSIONES, index=False, lineterminator="\n")
    print(f"Escrito {RUTA_EXCLUSIONES}: {len(exclusiones)} filas")
