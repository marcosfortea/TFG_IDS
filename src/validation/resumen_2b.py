"""Serie 2b (inundacion con curl): conexiones por clase y desfase de la ventana real, desde el conn.log de Zeek
sobre el pcap completo y el etiquetado por papel de nodo (label_fase2), igual que def_1..def_8.

SOLO descriptivo: cuenta clases y calcula la ventana real (primera y ultima conexion del atacante). No ejecuta
ningun modelo ni evaluacion. El intento descartado 2b_1_descartada_a no se lee.

Esperado (ini2.sh / prerregistro): el ataque empieza a los 2:00 y acaba a los 10:00 del primer paquete.
Desde la raiz: python -m src.validation.resumen_2b"""
import os

import pandas as pd
from scapy.utils import RawPcapReader

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2, ventana_real
from src.validation.figuras_loo import escribir_tabla

IP = {"W1": "10.0.1.10", "W2": "10.0.2.10"}
ATACANTE = {1: "W1", 2: "W2", 3: "W2", 4: "W1"}  # prerregistro del 19/11 (aclaracion cd6c2e6)
ESPERADO_INICIO, ESPERADO_FIN = 120.0, 600.0  # s desde el primer paquete (ini2.sh)
SALIDA = "results/ataque2b"
CLASES = ["ataque", "legitimo", "sin_datos", "otro"]


def primer_y_ultimo_paquete(pcap):
    primero = ultimo = None
    with RawPcapReader(pcap) as r:
        for _, m in r:
            t = m.sec + m.usec / 1e6
            primero = t if primero is None else primero
            ultimo = t
    return primero, ultimo


def hms(t):
    s = pd.Timestamp(t, unit="s", tz="UTC")
    return s.strftime("%H:%M:%S.") + f"{s.microsecond // 1000:03d}"


def coma(x, d=1):
    return f"{x:.{d}f}".replace(".", ",").replace("-", "−")


if __name__ == "__main__":
    os.makedirs(SALIDA, exist_ok=True)
    filas = []
    for n in range(1, 5):
        a, l = ATACANTE[n], "W2" if ATACANTE[n] == "W1" else "W1"
        conn = read_conn_log(f"prueba_fase1/zeek_2b_{n}/conn.log")
        et = label_fase2(conn, atacante_ip=IP[a], legitimo_ip=IP[l])
        cuenta = et["clase"].value_counts().to_dict()
        ini, fin = ventana_real(et, IP[a])
        p0, p1 = primer_y_ultimo_paquete(f"prueba_fase1/captura_2b_{n}.pcap")
        syn = conn[conn["history"].astype(str).str.startswith("S")]["id.orig_h"].value_counts().to_dict()
        fila = {"ejecucion": f"2b_{n}", "atacante": f"{a} ({IP[a]})", "legitimo": f"{l} ({IP[l]})", "conexiones": len(conn),
                **{c: int(cuenta.get(c, 0)) for c in CLASES}, "inicio_captura_utc": hms(p0), "fin_captura_utc": hms(p1),
                "ventana_real_inicio_utc": hms(float(ini)), "ventana_real_fin_utc": hms(float(fin)),
                "inicio_real_s": float(ini) - p0, "fin_real_s": float(fin) - p0,
                "desfase_inicio_s": float(ini) - p0 - ESPERADO_INICIO, "desfase_fin_s": float(fin) - p0 - ESPERADO_FIN,
                "conexiones_con_SYN_atacante": int(syn.get(IP[a], 0)), "conexiones_con_SYN_legitimo": int(syn.get(IP[l], 0))}
        filas.append(fila)
        print(fila, flush=True)
    df = pd.DataFrame(filas)
    df.to_csv(f"{SALIDA}/resumen_etiquetado_2b_numerico.csv", index=False, lineterminator="\n")
    t = df[["ejecucion", "atacante", "ataque", "legitimo", "sin_datos", "otro", "ventana_real_inicio_utc", "ventana_real_fin_utc"]].copy()
    t["inicio / fin real (s desde el 1.er paquete)"] = [f"{coma(a)} / {coma(b)}" for a, b in zip(df.inicio_real_s, df.fin_real_s)]
    t["desfase inicio / fin (s) frente a 120 / 600"] = [f"{coma(a)} / {coma(b)}" for a, b in zip(df.desfase_inicio_s, df.desfase_fin_s)]
    escribir_tabla("resumen_etiquetado_2b", t, SALIDA)
