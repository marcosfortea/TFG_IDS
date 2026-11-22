"""Conexiones por clase de los pilotos v4-v9 (peticion de Direccion del 22/11, contraste con la Tabla 16 de la
memoria). Mismo etiquetado por papel de nodo que las definitivas (label_fase2 sobre el conn.log completo de
EJECUCIONES); sin_datos y otro quedan fuera de ataque / legitimo, como en def_1-def_8. Solo lee datos.

Desde la raiz: python -m src.analysis.conexiones_pilotos"""
import os

import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2
from src.validation.piloto_contexto_n import EJECUCIONES

PILOTOS = [f"piloto_v{k}" for k in range(4, 10)]
SALIDA = "results/caracterizacion/conexiones_pilotos_v4_v9.csv"

if __name__ == "__main__":
    filas = []
    for e in PILOTOS:
        cfg = EJECUCIONES[e]
        c = label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])
        n = c["clase"].value_counts()
        filas.append({"ejecucion": e, "atacante_ip": cfg["atacante_ip"], "total": len(c),
                      **{k: int(n.get(k, 0)) for k in ["ataque", "legitimo", "sin_datos", "otro"]}})
    df = pd.DataFrame(filas)
    os.makedirs(os.path.dirname(SALIDA), exist_ok=True)
    df.to_csv(SALIDA, index=False, sep=";", lineterminator="\n")
    print(df.to_string(index=False))
