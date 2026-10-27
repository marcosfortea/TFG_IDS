"""Test de la variante sin_ipbytes: el filtro de Weka quita exactamente
orig_ip_bytes y resp_ip_bytes y conserva instancias, orden y clases. Usa Weka
de verdad sobre un ARFF sintetico pequeno."""
import os
import shutil
import tempfile

import pandas as pd

from src.ml.config_barrido import CARACTERISTICAS_EXCLUIDAS, VARIANTES
from src.ml.prepare_weka import _atributos_weka, _escribir
from src.ml.variantes import ErrorVariante, comprobar, derivar, leer_arff

assert VARIANTES["sin_ipbytes"]["excluidas"] == CARACTERISTICAS_EXCLUIDAS == ["orig_ip_bytes", "resp_ip_bytes"]
assert VARIANTES["exploratoria_10car"]["excluidas"] == [] and VARIANTES["exploratoria_10car"]["dir_arff"] == "data/weka"

FILAS = [  # proto, service, conn_state, duration, orig_bytes, resp_bytes, orig_pkts, orig_ip_bytes, resp_pkts, resp_ip_bytes, label
    ("tcp", "http", "RSTO", 1.711282, 20.0, 11595.0, 8.0, 352.0, 6.0, 11847.0, "DDoS"),
    ("udp", "dns", "SF", 0.024055, 68.0, 100.0, 2.0, 124.0, 2.0, 156.0, "BENIGN"),
    ("tcp", "ssl", "SF", 1.339651, 703.0, 3950.0, 11.0, 1283.0, 12.0, 4582.0, "BENIGN"),
    ("tcp", "ftp-data", "S0", 0.0, 0.0, 0.0, 1.0, 52.0, 0.0, 0.0, "DDoS"),
]
COLUMNAS = ["proto", "service", "conn_state", "duration", "orig_bytes", "resp_bytes", "orig_pkts",
            "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "label"]

tmp = tempfile.mkdtemp()
try:
    original, derivado, clave = (os.path.join(tmp, f) for f in ("orig.arff", "deriv.arff", "clave.csv"))
    tabla, _ = _atributos_weka(pd.DataFrame(FILAS, columns=COLUMNAS))
    _escribir(tabla, original, "ddos")
    pd.DataFrame({"label": [f[-1] for f in FILAS]}).to_csv(clave, index=False)

    derivar(original, derivado, CARACTERISTICAS_EXCLUIDAS)
    _, atributos, filas = leer_arff(derivado)
    assert atributos == ["proto", "service", "conn_state", "duration", "orig_bytes", "resp_bytes",
                         "orig_pkts", "resp_pkts", "class"], atributos
    resumen = comprobar(derivado, original, clave, CARACTERISTICAS_EXCLUIDAS)
    assert resumen["atributos"] == 8 and resumen["instancias"] == 4
    assert [f[-1] for f in filas] == ["DDoS", "BENIGN", "BENIGN", "DDoS"]
    assert [float(f[4]) for f in filas] == [20.0, 68.0, 703.0, 0.0]  # orig_bytes, en el mismo orden
    print("OK: el filtro quita exactamente orig_ip_bytes y resp_ip_bytes; conserva instancias, orden y clases")

    # Una clave con otro orden de clases hace fallar la comprobacion c)
    pd.DataFrame({"label": ["BENIGN", "DDoS", "BENIGN", "DDoS"]}).to_csv(clave, index=False)
    try:
        comprobar(derivado, original, clave, CARACTERISTICAS_EXCLUIDAS)
    except ErrorVariante as e:
        assert "clase distinta" in str(e)
    else:
        raise AssertionError("debia fallar con la clave desordenada")
    print("OK: comprobar detecta un cambio de orden o de clase")
finally:
    shutil.rmtree(tmp)
