"""conn.log truncados para la rejilla del barrido: truncador, Zeek -C por
ocurrencia y union, como en la validacion, hacia data/zeek/{pcap}_n{N}_conn.log.

- Si el log ya existe no se regenera: su SHA-256 tiene que coincidir con el
  anotado en docs/bitacora.md.
- Cada log nuevo se comprueba como en la validacion (cada conexion con
  min(N, paquetes de referencia), sin ausentes ni sobrantes salvo causas ya
  identificadas) y se marca como solo lectura. Si aparece una discrepancia
  que no sea fragmentacion_ip, se para.
- Con --borrar-occ, los pcaps occ de cada N distinto de 4 se borran en cuanto
  su log pasa la comprobacion (los de n = 4 se conservan como entrada del log
  de referencia del 05/10).
- Cada (pcap, N) deja una fila en results/logs_rejilla.csv.

Uso desde la raiz del repo:
    python -m src.validation.generar_logs_rejilla [--borrar-occ] [N ...]
(sin N, toda REJILLA_N)."""
import csv
import glob
import hashlib
import os
import re
import stat
import sys
import time

from src.capture.pcap_truncator import truncate_pcap
from src.labeling.label_conn import read_conn_log
from src.ml.config_barrido import PCAPS, REJILLA_N
from src.validation.validate_truncator import (
    _referencia, comprobar_truncado, diagnosticar, unir_conn_logs, zeek_por_ficheros,
)

BITACORA = "docs/bitacora.md"
TABLA = "results/logs_rejilla.csv"
CAUSAS_ADMITIDAS = {"fragmentacion_ip"}
N_CONSERVADO = 4


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def hash_en_bitacora(ruta):
    """SHA-256 anotado en la bitacora para ruta (fila de tabla `ruta` | `hash`), o None."""
    with open(BITACORA, encoding="utf-8") as f:
        m = re.search(rf"`{re.escape(ruta)}`\s*\|\s*`([0-9a-f]{{64}})`", f.read())
    return m.group(1) if m else None


def generar(pcap, n, causas):
    """Genera (o reutiliza) el log de pcap y n y lo comprueba. Devuelve (ruta, sha256, resumen)."""
    destino = f"data/zeek/{pcap}_n{n}_conn.log"
    resumen = {}
    if os.path.exists(destino):
        h, registrado = sha256(destino), hash_en_bitacora(destino)
        if h != registrado:
            raise SystemExit(f"PARADA: {destino} existe y su SHA-256 ({h}) no coincide con la bitacora ({registrado})")
        resumen["reutilizado"] = True
    else:
        os.makedirs("data/truncados", exist_ok=True)
        inicio = time.perf_counter()
        contadores = truncate_pcap(f"data/pcaps/{pcap}.pcap", _referencia(pcap), f"data/truncados/{pcap}", n)
        resumen["tiempo_truncador_s"] = round(time.perf_counter() - inicio, 1)
        inicio = time.perf_counter()
        conn_logs = zeek_por_ficheros(f"{pcap}_n{n}", contadores["num_ficheros"])
        resumen["tiempo_zeek_s"] = round(time.perf_counter() - inicio, 1)
        unir_conn_logs(conn_logs, destino)
        resumen["ficheros_occ"] = contadores["num_ficheros"]
        h = sha256(destino)

    referencia, truncado = read_conn_log(_referencia(pcap)), read_conn_log(destino)
    lineas, total = comprobar_truncado(referencia, truncado, n, causas)
    resumen["conexiones_ref"], resumen["conexiones_trunc"] = len(referencia), len(truncado)
    resumen["discrepancias"] = dict(total)
    print(f"--- {pcap}, n={n}: {destino}\n" + "\n".join(lineas))
    otras = {c: v for c, v in total.items() if c not in CAUSAS_ADMITIDAS}
    if otras:
        raise SystemExit(f"PARADA: {pcap} n={n} tiene discrepancias que no son fragmentacion_ip: {otras}")

    if not resumen.get("reutilizado"):
        os.chmod(destino, stat.S_IREAD)  # solo lectura
    return destino, h, resumen


def borrar_occ(pcap, n):
    """Borra los pcaps occ de pcap y n (nunca los de n = 4). Devuelve (ficheros, MB)."""
    if n == N_CONSERVADO:
        return 0, 0.0
    ficheros = glob.glob(f"data/truncados/{pcap}_n{n}_occ*.pcap")
    mb = sum(os.path.getsize(f) for f in ficheros) / 2**20
    for f in ficheros:
        os.remove(f)
    return len(ficheros), round(mb, 1)


def anotar(fila):
    """Anade o sustituye la fila (pcap, n) de results/logs_rejilla.csv."""
    columnas = ["pcap", "n", "conexiones_ref", "conexiones_trunc", "discrepancias", "fragmentacion_ip",
                "tiempo_truncador_s", "tiempo_zeek_s", "ficheros_occ", "reutilizado", "sha256"]
    filas = []
    if os.path.exists(TABLA):
        with open(TABLA, encoding="utf-8", newline="") as f:
            filas = [r for r in csv.DictReader(f) if (r["pcap"], r["n"]) != (fila["pcap"], str(fila["n"]))]
    filas.append(fila)
    os.makedirs(os.path.dirname(TABLA), exist_ok=True)
    with open(TABLA, "w", encoding="utf-8", newline="") as f:
        escritor = csv.DictWriter(f, fieldnames=columnas, lineterminator="\n")
        escritor.writeheader()
        escritor.writerows(filas)


if __name__ == "__main__":
    argumentos = sys.argv[1:]
    borrar = "--borrar-occ" in argumentos
    rejilla = [int(a) for a in argumentos if a != "--borrar-occ"] or REJILLA_N
    for pcap in PCAPS:
        causas, _ = diagnosticar(pcap)
        for n in rejilla:
            destino, h, resumen = generar(pcap, n, causas)
            if borrar:
                resumen["occ_borrados"] = borrar_occ(pcap, n)
            anotar({
                "pcap": pcap, "n": n, "conexiones_ref": resumen["conexiones_ref"],
                "conexiones_trunc": resumen["conexiones_trunc"], "discrepancias": sum(resumen["discrepancias"].values()),
                "fragmentacion_ip": resumen["discrepancias"].get("fragmentacion_ip", 0),
                "tiempo_truncador_s": resumen.get("tiempo_truncador_s", ""), "tiempo_zeek_s": resumen.get("tiempo_zeek_s", ""),
                "ficheros_occ": resumen.get("ficheros_occ", ""), "reutilizado": bool(resumen.get("reutilizado")), "sha256": h,
            })
            print(f"RESULTADO {destino} sha256={h} {resumen}\n", flush=True)
