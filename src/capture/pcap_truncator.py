import bisect
import ipaddress
from collections import defaultdict

import pandas as pd
from scapy.utils import RawPcapReader, RawPcapWriter

from src.labeling.label_conn import read_conn_log

# Las fronteras de cada conexion NO se deciden aqui: se toman del conn.log de
# Zeek sobre el pcap completo (artefacto de referencia, ver bitacora). Cada
# paquete TCP/UDP se asigna a la conexion MAS RECIENTE de su 5-tupla con
# ts <= T, donde T es el mayor timestamp visto hasta ese paquete en su 5-tupla
# (incluido el suyo). Asi se respeta el orden de llegada, que es el que sigue
# Zeek: el pcap tiene timestamps no monotonos (p. ej. un SYN-ACK escrito antes
# que su SYN, con el SYN 12 us anterior), y con el timestamp del propio
# paquete el SYN caeria en la conexion anterior. No se usa duration: Zeek
# sigue contando en una conexion los paquetes posteriores a su cierre (FIN
# retransmitidos, ACK final) aunque su duration ya no crezca. Las conexiones de una misma 5-tupla
# se numeran por ts (1, 2, 3...) y la k-esima va al fichero de salida occ{k}:
# asi ningun fichero tiene dos conexiones con la misma 5-tupla, y Zeek no
# puede fusionarlas aunque falten sus FIN/RST.
TOLERANCIA_US = 1  # 1 microsegundo en la comparacion de tiempos

LINKTYPE_ETHERNET = 1
PROTOCOLOS = {"tcp": 6, "udp": 17}


def _extraer(raw):
    """(es_ip, clave): clave es la 5-tupla sin sentido de un paquete TCP/UDP, o
    None si es IP de otro tipo (ICMP, fragmento no inicial...). Se lee a mano
    de los bytes de la trama Ethernet: nunca se reconstruye el paquete."""
    tipo, off = raw[12:14], 14
    while tipo in (b"\x81\x00", b"\x88\xa8"):  # etiquetas VLAN
        tipo, off = raw[off + 2:off + 4], off + 4

    if tipo == b"\x08\x00" and len(raw) >= off + 20:  # IPv4
        if int.from_bytes(raw[off + 6:off + 8], "big") & 0x1FFF:
            return True, None  # fragmento no inicial: no lleva cabecera de transporte
        protocolo = raw[off + 9]
        src, dst = raw[off + 12:off + 16], raw[off + 16:off + 20]
        t = off + (raw[off] & 0x0F) * 4
    elif tipo == b"\x86\xdd" and len(raw) >= off + 40:  # IPv6 sin cabeceras de extension
        protocolo = raw[off + 6]
        src, dst = raw[off + 8:off + 24], raw[off + 24:off + 40]
        t = off + 40
    else:
        return False, None  # ARP, 802.3/LLC...

    if protocolo not in PROTOCOLOS.values() or len(raw) < t + 4:
        return True, None

    a, b = src + raw[t:t + 2], dst + raw[t + 2:t + 4]
    return True, (protocolo, min(a, b), max(a, b))


def _clave_conn(proto, h1, p1, h2, p2):
    a = ipaddress.ip_address(h1).packed + int(p1).to_bytes(2, "big")
    b = ipaddress.ip_address(h2).packed + int(p2).to_bytes(2, "big")
    return PROTOCOLOS[proto], min(a, b), max(a, b)


def indexar_conexiones(conn_log):
    """{5-tupla: [(inicio_us, k, indice_conexion), ...]} de las conexiones
    TCP/UDP del conn.log, ordenadas por ts, con k = ocurrencia de la 5-tupla."""
    df = read_conn_log(conn_log)
    df = df[df["proto"].isin(PROTOCOLOS)]
    ts = pd.to_numeric(df["ts"])

    indice = defaultdict(list)
    filas = zip(df.index, df["proto"], df["id.orig_h"], df["id.orig_p"], df["id.resp_h"], df["id.resp_p"], ts)
    for i, proto, h1, p1, h2, p2, t in filas:
        indice[_clave_conn(proto, h1, p1, h2, p2)].append((round(t * 1_000_000), i))

    return {
        clave: [(ini, k, i) for k, (ini, i) in enumerate(sorted(conexiones), start=1)]
        for clave, conexiones in indice.items()
    }


def asignar(conexiones, inicios, t):
    """(k, indice_conexion, ambiguo) de la conexion mas reciente con
    ts <= t (+ tolerancia), o None si el paquete es anterior a todas.
    ambiguo: otra conexion de la 5-tupla empieza a menos de la tolerancia del
    paquete, asi que la eleccion depende del microsegundo."""
    j = bisect.bisect_right(inicios, t + TOLERANCIA_US) - 1
    if j < 0:
        return None
    _, k, i = conexiones[j]
    vecinas = bisect.bisect_right(inicios, t + TOLERANCIA_US) - bisect.bisect_left(inicios, t - TOLERANCIA_US)
    return k, i, vecinas > 1


def truncate_pcap(pcap_entrada, conn_log, prefijo_salida, n):
    """Escribe los n primeros paquetes de cada conexion TCP/UDP del conn_log en
    {prefijo_salida}_n{n}_occ{k}.pcap, con k la ocurrencia de su 5-tupla.
    ICMP y el resto de IP que no es TCP/UDP van integros a occ1; lo que no es
    IP no se escribe. Bytes, timestamp y wirelen originales, en orden.

    Devuelve los contadores, incluidos los tres de control que deben ser 0:
    paquetes TCP/UDP sin conexion (anteriores a todas las de su 5-tupla),
    paquetes ambiguos entre dos conexiones (inicios a menos de la tolerancia)
    y conexiones sin paquetes."""
    indice = indexar_conexiones(conn_log)
    inicios = {clave: [c[0] for c in conexiones] for clave, conexiones in indice.items()}
    n_conexiones = sum(len(v) for v in indice.values())
    num_ficheros = max((len(v) for v in indice.values()), default=1)
    ficheros = [f"{prefijo_salida}_n{n}_occ{k}.pcap" for k in range(1, num_ficheros + 1)]

    paquetes_por_conexion = defaultdict(int)
    mayor_ts = {}  # 5-tupla -> mayor timestamp (us) visto hasta ahora
    leidos = escritos = no_ip = sin_conexion = en_varias = 0

    with RawPcapReader(pcap_entrada) as lector:
        pcapng = hasattr(lector, "interfaces")
        escritores = None

        for raw, meta in lector:
            if escritores is None:
                if pcapng:
                    if len(lector.interfaces) != 1:
                        raise ValueError(f"se esperaba una interfaz, hay {len(lector.interfaces)}")
                    linktype, tsresol = meta.linktype, meta.tsresol
                else:
                    linktype, tsresol = lector.linktype, 10**9 if lector.nano else 10**6
                if linktype != LINKTYPE_ETHERNET or tsresol != 10**6:
                    raise ValueError(f"no soportado: linktype={linktype}, tsresol={tsresol}")
                escritores = [RawPcapWriter(f, linktype=linktype, snaplen=262144) for f in ficheros]
                for e in escritores:
                    e.write_header(None)

            if pcapng:
                sec, usec = divmod((meta.tshigh << 32) + meta.tslow, tsresol)
            else:
                sec, usec = meta.sec, meta.usec
            leidos += 1

            es_ip, clave = _extraer(raw)
            if not es_ip:
                no_ip += 1
                continue

            k = 1
            if clave is not None:
                t = max(mayor_ts.get(clave, 0), sec * 1_000_000 + usec)
                mayor_ts[clave] = t
                asignada = asignar(indice.get(clave, []), inicios.get(clave, []), t)
                if asignada is None:
                    sin_conexion += 1
                    continue
                k, i, ambiguo = asignada
                en_varias += ambiguo
                paquetes_por_conexion[i] += 1
                if paquetes_por_conexion[i] > n:
                    continue

            escritores[k - 1].write_packet(raw, sec=sec, usec=usec, wirelen=meta.wirelen)
            escritos += 1

    for e in escritores or [RawPcapWriter(f, linktype=LINKTYPE_ETHERNET, snaplen=262144) for f in ficheros]:
        e.close()

    conexiones_por_fichero = defaultdict(int)
    for conexiones in indice.values():
        for _, k, _ in conexiones:
            conexiones_por_fichero[k] += 1

    return {
        "paquetes_leidos": leidos,
        "paquetes_escritos": escritos,
        "paquetes_no_ip": no_ip,
        "paquetes_tcp_udp_sin_conexion": sin_conexion,
        "paquetes_ambiguos": en_varias,
        "conexiones_tcp_udp": n_conexiones,
        "conexiones_sin_paquetes": n_conexiones - len(paquetes_por_conexion),
        "conexiones_truncadas": sum(1 for c in paquetes_por_conexion.values() if c > n),
        "num_ficheros": num_ficheros,
        "conexiones_por_fichero": dict(sorted(conexiones_por_fichero.items())),
        "ficheros": ficheros,
    }


if __name__ == "__main__":
    import sys

    contador = truncate_pcap(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]))
    for clave, valor in contador.items():
        print(f"{clave}: {valor}")
