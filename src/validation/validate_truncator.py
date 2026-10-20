"""Validacion del truncador (conexion mas reciente de la 5-tupla con ts <= T,
T = mayor timestamp visto en la 5-tupla;
un pcap por ocurrencia de 5-tupla) sobre los dos pcaps del dataset:

a) n=100000: el conn.log unido debe ser identico al de referencia en todos los
   campos salvo uid (aleatorio en cada ejecucion de Zeek);
c) n=1, 2, 4: ninguna conexion ausente ni sobrante, y cada una con
   min(n, orig_pkts + resp_pkts de la referencia) paquetes (ICMP pasa entero).

Criterio de exito: cero discrepancias SIN causa identificada. Cada
discrepancia se clasifica por la causa de su 5-tupla, calculada sobre el pcap
original antes de truncar:
- fragmentacion_ip: la 5-tupla tiene datagramas IPv4 fragmentados (Zeek fecha
  la conexion con el ultimo fragmento y cuenta un paquete por datagrama);
- desorden_temporal: algun paquete de la 5-tupla va a una conexion distinta
  segun la regla del truncador (mayor timestamp visto en la 5-tupla) o segun
  el orden del fichero (Zeek), porque el pcap tiene timestamps no monotonos;
- sin_causa: ninguna de las anteriores.

Se ejecuta desde la raiz del repo: python -m src.validation.validate_truncator"""
import functools
import os
import subprocess
import time
from collections import Counter

import numpy as np
from scapy.utils import RawPcapReader

from src.capture.pcap_truncator import TOLERANCIA_US, _clave_conn, _extraer, asignar, indexar_conexiones, truncate_pcap
from src.labeling.label_conn import read_conn_log

PCAPS = ["ddos_ventana", "benigno_1130_1330"]
N_MAX = 100000
N_CORTOS = [1, 2, 4]
INFORME = "results/validacion_truncador.txt"

CLAVE =["ts", "proto", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"]


@functools.lru_cache(maxsize=None)
def repo_en_wsl():
    """Directorio de trabajo (la raiz del repo) visto desde WSL, con wslpath:
    sin rutas absolutas en el codigo."""
    r = subprocess.run(["wsl", "-d", "Ubuntu", "wslpath", "-a", os.getcwd().replace("\\", "/")],
                       capture_output=True, text=True, check=True)
    return r.stdout.strip()


def _referencia(pcap):
    return f"data/zeek/{pcap}_conn.log"


def _fragmento_inicial(raw):
    tipo, off = raw[12:14], 14
    while tipo in (b"\x81\x00", b"\x88\xa8"):
        tipo, off = raw[off + 2:off + 4], off + 4
    return tipo == b"\x08\x00" and int.from_bytes(raw[off + 6:off + 8], "big") & 0x3FFF == 0x2000


def diagnosticar(pcap):
    """Una pasada por el pcap original: causa de cada 5-tupla problematica y
    clasificacion de los paquetes TCP/UDP sin conexion."""
    indice = indexar_conexiones(_referencia(pcap))
    inicios = {c: [x[0] for x in v] for c, v in indice.items()}
    fragmentadas, desordenadas = set(), set()
    sin_conexion = Counter()
    posicion = {}  # 5-tupla -> indice de su conexion actual segun el orden del fichero
    mayor_ts = {}  # 5-tupla -> mayor timestamp visto (regla del truncador)

    with RawPcapReader(f"data/pcaps/{pcap}.pcap") as lector:
        for raw, m in lector:
            _, clave = _extraer(raw)
            if clave is None:
                continue
            t = (m.tshigh << 32) + m.tslow
            fragmento = _fragmento_inicial(raw)
            if fragmento:
                fragmentadas.add(clave)

            ini = inicios.get(clave, [])
            mayor_ts[clave] = max(mayor_ts.get(clave, 0), t)
            asignada = asignar(indice.get(clave, []), ini, mayor_ts[clave])
            # Orden del fichero: se pasa a la conexion siguiente cuando llega el
            # paquete cuyo timestamp es su ts (el primero que Zeek le atribuye)
            j = posicion.get(clave, -1)
            if j + 1 < len(ini) and abs(ini[j + 1] - t) <= TOLERANCIA_US:
                j += 1
            posicion[clave] = j
            if (asignada[0] if asignada else None) != (j + 1 if j >= 0 else None):
                desordenadas.add(clave)
            if asignada is None:
                sin_conexion["fragmentacion_ip" if fragmento else "sin_causa"] += 1

    causas = {c: "desorden_temporal" for c in desordenadas}
    causas.update({c: "fragmentacion_ip" for c in fragmentadas})
    return causas, sin_conexion


def _causa(fila, causas):
    if fila["proto"] not in ("tcp", "udp"):
        return "sin_causa"
    clave = _clave_conn(fila["proto"], fila["id.orig_h"], fila["id.orig_p"], fila["id.resp_h"], fila["id.resp_p"])
    return causas.get(clave, "sin_causa")


def _clasificar(df, causas):
    return Counter(_causa(f, causas) for _, f in df.iterrows())


def zeek_por_ficheros(prefijo, num_ficheros):
    """Pasa cada data/truncados/{prefijo}_occ{k}.pcap por Zeek por separado y
    copia su conn.log a data/zeek/occ/. Devuelve las rutas, en orden de k.

    -d Ubuntu: la distro por defecto de WSL es docker-desktop, sin bash.
    /opt/zeek/bin/zeek: bash no interactivo no aplica el PATH de ~/.bashrc.
    El bucle va por stdin: pasado como argumento, wsl.exe lo trocea."""
    os.makedirs("data/zeek/occ", exist_ok=True)
    repo = repo_en_wsl()
    bucle = (
        f"for k in $(seq 1 {num_ficheros}); do\n"
        f"  mkdir -p ~/occ/{prefijo}_occ$k && cd ~/occ/{prefijo}_occ$k && rm -f *.log && "
        f"/opt/zeek/bin/zeek -C -r {repo}/data/truncados/{prefijo}_occ$k.pcap && "
        f"cp conn.log {repo}/data/zeek/occ/{prefijo}_occ${{k}}_conn.log || exit 1\n"
        f"done\n"
    )
    subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-s"], input=bucle.encode(), check=True)
    return [f"data/zeek/occ/{prefijo}_occ{k}_conn.log" for k in range(1, num_ficheros + 1)]


def unir_conn_logs(rutas, destino):
    """Une conn.log con la cabecera de uno solo y las filas de todos (y su #close)."""
    cabecera, filas, cierre = [], [], []
    for j, ruta in enumerate(rutas):
        with open(ruta, encoding="utf-8") as f:
            lineas = f.read().splitlines()
        if j == 0:
            cabecera = [l for l in lineas if l.startswith("#") and not l.startswith("#close")]
            cierre = [l for l in lineas if l.startswith("#close")]
        filas += [l for l in lineas if not l.startswith("#")]
    with open(destino, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(cabecera + filas + cierre) + "\n")


def _emparejar(original, truncado):
    return original.merge(truncado, on=CLAVE, how="outer", suffixes=("_orig", "_trunc"), indicator=True)


def _ejemplos(df, columnas, k=3):
    return ["      " + linea for linea in df[columnas].head(k).to_string(index=False).splitlines()]


def _apartado(nombre, df, causas, columnas, lineas, total):
    """Anade al informe un apartado de discrepancias clasificado por causa."""
    clases = _clasificar(df, causas)
    lineas.append(f"  {nombre}: {len(df)} {dict(clases)}")
    for causa in sorted(clases):
        lineas += _ejemplos(df[[_causa(f, causas) == causa for _, f in df.iterrows()]], columnas)
    total.update(clases)


def comparar_identico(original, truncado, causas):
    """(lineas, Counter de discrepancias por causa) comparando todos los campos salvo uid."""
    lineas = [f"  Conexiones: referencia={len(original)}, truncado={len(truncado)}"]
    total = Counter()
    m = _emparejar(original, truncado)
    _apartado("Ausentes", m[m["_merge"] == "left_only"], causas,
              CLAVE + ["history_orig", "orig_pkts_orig", "resp_pkts_orig"], lineas, total)
    _apartado("Sobrantes", m[m["_merge"] == "right_only"], causas,
              CLAVE + ["history_trunc", "orig_pkts_trunc", "resp_pkts_trunc"], lineas, total)

    ambos = m[m["_merge"] == "both"]
    campos = [c for c in original.columns if c not in CLAVE and c != "uid"]
    distinta = np.zeros(len(ambos), dtype=bool)
    por_campo = {}
    for campo in campos:
        x, y = ambos[f"{campo}_orig"], ambos[f"{campo}_trunc"]
        d = (~((x == y) | (x.isna() & y.isna()))).to_numpy()
        por_campo[campo] = int(d.sum())
        distinta |= d
    lineas.append(f"  Diferencias por campo: {por_campo}")
    _apartado("Emparejadas con algun campo distinto", ambos[distinta], causas,
              CLAVE + ["orig_pkts_orig", "orig_pkts_trunc", "history_orig", "history_trunc"], lineas, total)
    return lineas, total


def comprobar_truncado(original, truncado, n, causas):
    """(lineas, Counter de discrepancias por causa): cada conexion con min(n, paquetes)."""
    lineas = [f"  Conexiones: referencia={len(original)}, truncado={len(truncado)}"]
    total = Counter()
    m = _emparejar(original, truncado)
    _apartado("Ausentes", m[m["_merge"] == "left_only"], causas,
              CLAVE + ["history_orig", "orig_pkts_orig", "resp_pkts_orig"], lineas, total)
    _apartado("Sobrantes", m[m["_merge"] == "right_only"], causas,
              CLAVE + ["history_trunc", "orig_pkts_trunc", "resp_pkts_trunc"], lineas, total)

    ambos = m[m["_merge"] == "both"]
    paquetes = ambos["orig_pkts_orig"] + ambos["resp_pkts_orig"]
    esperado = np.where(ambos["proto"].isin(["tcp", "udp"]), np.minimum(n, paquetes), paquetes)
    distinto = ambos[(ambos["orig_pkts_trunc"] + ambos["resp_pkts_trunc"]).to_numpy() != esperado]
    _apartado("Paquetes distintos de min(n, referencia)", distinto, causas,
              CLAVE + ["orig_pkts_orig", "resp_pkts_orig", "orig_pkts_trunc", "resp_pkts_trunc"], lineas, total)
    return lineas, total


def ejecutar(pcap, n, causas, informe, resumen):
    os.makedirs("data/truncados", exist_ok=True)
    inicio = time.perf_counter()
    contadores = truncate_pcap(f"data/pcaps/{pcap}.pcap", _referencia(pcap), f"data/truncados/{pcap}", n)
    t_trunc = round(time.perf_counter() - inicio, 1)

    inicio = time.perf_counter()
    conn_logs = zeek_por_ficheros(f"{pcap}_n{n}", contadores["num_ficheros"])
    t_zeek = round(time.perf_counter() - inicio, 1)
    unido = f"data/zeek/{pcap}_n{n}_val_conn.log"
    unir_conn_logs(conn_logs, unido)

    informe.append(f"--- {pcap}, n={n} ---")
    informe.append(f"  tiempo truncador: {t_trunc} s; tiempo Zeek ({contadores['num_ficheros']} ficheros): {t_zeek} s")
    informe += [f"  {k}: {v}" for k, v in contadores.items() if k not in ("ficheros", "conexiones_por_fichero")]

    original, truncado = read_conn_log(_referencia(pcap)), read_conn_log(unido)
    if n == N_MAX:
        lineas, total = comparar_identico(original, truncado, causas)
    else:
        lineas, total = comprobar_truncado(original, truncado, n, causas)
    informe += lineas + [f"  DISCREPANCIAS: {sum(total.values())} {dict(total)}", ""]
    resumen.append((pcap, n, t_trunc, t_zeek, contadores["num_ficheros"], total))
    return unido


def _escribir(informe):
    os.makedirs(os.path.dirname(INFORME), exist_ok=True)
    with open(INFORME, "w", encoding="utf-8") as f:
        f.write("\n".join(informe) + "\n")
    print("\n".join(informe))


if __name__ == "__main__":
    informe = [
        "Validacion del truncador: conexion mas reciente de la 5-tupla con ts <= T",
        "(T = mayor timestamp visto en la 5-tupla, orden de llegada),",
        "un pcap por ocurrencia de 5-tupla. Criterio: cero discrepancias sin causa identificada.",
        "",
    ]
    resumen = []
    for pcap in PCAPS:
        causas, sin_conexion = diagnosticar(pcap)
        informe.append(f"=== {pcap}: 5-tuplas con causa identificada {dict(Counter(causas.values()))}; "
                       f"paquetes TCP/UDP sin conexion por causa {dict(sin_conexion)}")
        informe.append("")
        for n in [N_MAX] + N_CORTOS:
            unido = ejecutar(pcap, n, causas, informe, resumen)
            if n == 4:
                with open(unido, encoding="utf-8") as origen, \
                        open(f"data/zeek/{pcap}_n4_conn_provisional.log", "w", encoding="utf-8", newline="\n") as destino:
                    destino.write(origen.read())

    informe.append("=== Resumen")
    informe.append("pcap | n | truncador (s) | Zeek (s) | K | discrepancias por causa")
    sin_causa = 0
    for pcap, n, t_trunc, t_zeek, k, total in resumen:
        informe.append(f"{pcap} | {n} | {t_trunc} | {t_zeek} | {k} | {sum(total.values())} {dict(total)}")
        sin_causa += total.get("sin_causa", 0)
    informe.append("")
    informe.append(f"RESULTADO: {sin_causa} discrepancias sin causa identificada. "
                   "conn.log de n=4 escritos con sufijo _provisional.")
    _escribir(informe)
