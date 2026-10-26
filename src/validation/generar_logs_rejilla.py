"""conn.log truncados para la rejilla del barrido: truncador, Zeek -C por
ocurrencia y union, como en la validacion, hacia data/zeek/{pcap}_n{N}_conn.log.

- Si el log ya existe no se regenera: su SHA-256 tiene que coincidir con el
  anotado en docs/bitacora.md.
- Cada log nuevo se comprueba como en la validacion (cada conexion con
  min(N, paquetes de referencia), sin ausentes ni sobrantes salvo causas ya
  identificadas) y se marca como solo lectura. Si aparece una discrepancia
  sin causa, se para.

Uso desde la raiz del repo: python -m src.validation.generar_logs_rejilla [N ...]
(sin argumentos, toda REJILLA_N)."""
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

    lineas, total = comprobar_truncado(read_conn_log(_referencia(pcap)), read_conn_log(destino), n, causas)
    resumen["discrepancias"] = dict(total)
    print(f"--- {pcap}, n={n}: {destino}\n" + "\n".join(lineas))
    if total.get("sin_causa"):
        raise SystemExit(f"PARADA: {pcap} n={n} tiene {total['sin_causa']} discrepancias sin causa identificada")

    if not resumen.get("reutilizado"):
        os.chmod(destino, stat.S_IREAD)  # solo lectura
    return destino, h, resumen


if __name__ == "__main__":
    rejilla = [int(a) for a in sys.argv[1:]] or REJILLA_N
    for pcap in PCAPS:
        causas, _ = diagnosticar(pcap)
        for n in rejilla:
            destino, h, resumen = generar(pcap, n, causas)
            print(f"RESULTADO {destino} sha256={h} {resumen}\n")
