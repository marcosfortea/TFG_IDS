"""Punto 3 del prerregistro (6c499ed, aclaracion cd6c2e6, confirmaciones de 19/11 y 20/11): deteccion por tasa de SYN.
Sobre def_1..def_8 y las 4 ejecuciones de 2b (12 en total).

- Serie: SYN cliente->servidor (bandera SYN sin ACK, destino 10.0.100.10) por ventanas de 100 ms (principal) y de 1 s
  (sensibilidad). Ventanas alineadas a multiplos de su duracion contados desde el primer paquete del pcap; solo
  ventanas completas (las que acaban antes del ultimo paquete).
- Periodo de ataque = ventana_real de label_fase2 (ts minimo a ts maximo de las conexiones del atacante). Ventana sin ataque =
  ventana entera fuera de ese intervalo (acaba antes de su inicio o empieza despues de su fin).
- Umbral de la ejecucion k = maximo del recuento por ventana en las ventanas sin ataque de las OTRAS ejecuciones. Principal:
  las otras 11. Sensibilidad: solo las de la misma familia (7 para LOIC, 3 para 2b).
- Deteccion = primera ventana que se solapa con el periodo de ataque y tiene recuento ESTRICTAMENTE mayor que el umbral;
  la alarma se emite al cierre de la ventana. Tiempo hasta la deteccion = cierre de esa ventana - primer SYN del atacante
  (inicio de la ventana real). Falsas alarmas = ventanas sin ataque de la propia ejecucion con recuento > umbral.
No se anade ningun otro analisis ni umbral. Desde la raiz: python -m src.validation.tasa_syn"""
import os
import subprocess

import numpy as np
import pandas as pd

from src.labeling.label_conn import read_conn_log
from src.labeling.label_fase2 import label_fase2, ventana_real
from src.validation.figuras_loo import c, escribir_tabla
from src.validation.piloto_contexto_n import EJECUCIONES
from src.validation.validate_truncator import repo_en_wsl

SALIDA = "results/ataque2b"
DIR_SYN = "data/syn"  # tiempos de SYN extraidos con tshark, sin git
SERVIDOR = "10.0.100.10"
RUNS = [f"def_{k}" for k in range(1, 9)] + [f"2b_{k}" for k in range(1, 5)]
VENTANAS = {"100 ms": 0.1, "1 s": 1.0}
FAMILIA = {r: ("LOIC" if r.startswith("def_") else "2b") for r in RUNS}


def extraer(e):
    """Tiempos (epoch) de los SYN cliente->servidor y primer/ultimo paquete del pcap."""
    os.makedirs(DIR_SYN, exist_ok=True)
    r = repo_en_wsl()
    pcap = EJECUCIONES[e]["pcap"]
    destino = f"{DIR_SYN}/{e}.txt"
    if not os.path.exists(destino):
        orden = (f'tshark -r {r}/{pcap} -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst=={SERVIDOR}" -T fields '
                 f'-e frame.time_epoch > {r}/{destino}\n')
        subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=orden.encode(), check=True)
    cap = subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], capture_output=True, check=True,  # bytes: sin CRLF
                         input=f"TZ=UTC capinfos -a -e -T -m {r}/{pcap}\n".encode()).stdout.decode().strip().splitlines()[-1].split(",")
    t0, t1 = [pd.Timestamp(x, tz="UTC").timestamp() for x in cap[-2:]]
    return np.loadtxt(destino), t0, t1


def preparar(e):
    syn, t0, t1 = extraer(e)
    cfg = EJECUCIONES[e]
    conn = label_fase2(read_conn_log(cfg["conn_log_ref"]), atacante_ip=cfg["atacante_ip"], legitimo_ip=cfg["legitimo_ip"])
    ini, fin = (float(x) for x in ventana_real(conn, cfg["atacante_ip"]))
    series = {}
    for nombre, w in VENTANAS.items():
        n = int((t1 - t0) // w)  # ventanas completas
        cuentas = np.bincount(((syn - t0) // w).astype(int)[(syn - t0) >= 0], minlength=n + 1)[:n]
        ini_v = t0 + np.arange(n) * w
        fin_v = ini_v + w
        sin_ataque = (fin_v <= ini) | (ini_v > fin)
        series[nombre] = {"cuentas": cuentas, "inicio": ini_v, "fin": fin_v, "sin_ataque": sin_ataque}
    return {"syn": len(syn), "ini": ini, "fin": fin, "series": series}


def evaluar(d, e, nombre, pool):
    s = d[e]["series"][nombre]
    umbral = max(int(d[o]["series"][nombre]["cuentas"][d[o]["series"][nombre]["sin_ataque"]].max()) for o in pool)
    ataque = ~s["sin_ataque"]
    exceden = s["cuentas"] > umbral
    det = np.where(ataque & exceden)[0]
    falsas = int((s["sin_ataque"] & exceden).sum())
    fila = {"ejecucion": e, "familia": FAMILIA[e], "ventana": nombre, "umbral": umbral, "ventanas_solo_legitimas": int(s["sin_ataque"].sum()),
            "falsas_alarmas": falsas, "maximo_propio_sin_ataque": int(s["cuentas"][s["sin_ataque"]].max())}
    if len(det):
        i = det[0]
        fila.update(detectada="si", tiempo_hasta_deteccion_s=float(s["fin"][i] - d[e]["ini"]))
    else:
        fila.update(detectada="no", tiempo_hasta_deteccion_s=np.nan)
    return fila


if __name__ == "__main__":
    os.makedirs(SALIDA, exist_ok=True)
    d = {}
    for e in RUNS:
        d[e] = preparar(e)
        print(e, "SYN cliente->servidor:", d[e]["syn"], "| ventana real", round(d[e]["ini"], 3), round(d[e]["fin"], 3), flush=True)
    filas = []
    for e in RUNS:
        for nombre in VENTANAS:
            otras = [o for o in RUNS if o != e]
            misma = [o for o in otras if FAMILIA[o] == FAMILIA[e]]
            for pool_nombre, pool in (("las otras 11", otras), (f"misma familia ({len(misma)})", misma)):
                filas.append({**evaluar(d, e, nombre, pool), "umbral_de": pool_nombre})
    df = pd.DataFrame(filas)
    df.to_csv(f"{SALIDA}/tasa_syn_numerico.csv", index=False, lineterminator="\n")
    t = pd.DataFrame([{"Ejecución": r.ejecucion, "Ventana": r.ventana, "Umbral calculado con": r.umbral_de, "Umbral (SYN/ventana)": r.umbral,
                       "Ventanas solo legítimas": r.ventanas_solo_legitimas, "Falsas alarmas": r.falsas_alarmas,
                       "Detectada": r.detectada,
                       "Tiempo hasta la detección (s)": "" if r.detectada == "no" else c(r.tiempo_hasta_deteccion_s, 3)}
                      for r in df.itertuples()])
    escribir_tabla("tasa_syn", t, SALIDA)
    print(open(f"{SALIDA}/tasa_syn.md", encoding="utf-8").read())
