import os
import tempfile

from scapy.all import ICMP, IP, LLC, STP, TCP, Dot3, Ether, RawPcapReader, wrpcap

from src.capture.pcap_truncator import truncate_pcap

# conn.log sintetico: solo las columnas que usa el truncador (duration se deja
# para comprobar que ya no influye en la asignacion)
CABECERA = "\n".join([
    "#separator \\x09",
    "#unset_field\t-",
    "#path\tconn",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration",
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tinterval",
])


def _tcp(src, dst, sport, dport, t, flags="A"):
    pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = t
    return pkt


def _c(t, flags="A"):
    """Cliente 10.0.0.1:5000 -> servidor 10.0.0.2:80."""
    return _tcp("10.0.0.1", "10.0.0.2", 5000, 80, t, flags)


def _s(t, flags="A"):
    return _tcp("10.0.0.2", "10.0.0.1", 80, 5000, t, flags)


def _conn(ts, duracion, uid):
    return f"{ts:.6f}\t{uid}\t10.0.0.1\t5000\t10.0.0.2\t80\ttcp\t{duracion}"


def _crudo(ruta):
    with RawPcapReader(ruta) as r:
        return [(raw, m.sec, m.usec, m.wirelen) for raw, m in r]


def _truncar(paquetes, conexiones, n):
    """Devuelve (contadores, {k: paquetes crudos de occ{k}}, paquetes crudos de entrada)."""
    tmp = tempfile.mkdtemp()
    pcap, conn = os.path.join(tmp, "in.pcap"), os.path.join(tmp, "conn.log")
    wrpcap(pcap, paquetes)
    with open(conn, "w", encoding="utf-8") as f:
        f.write(CABECERA + "\n" + "\n".join(conexiones) + "\n")
    contador = truncate_pcap(pcap, conn, os.path.join(tmp, "out"), n)
    salidas = {k: _crudo(f) for k, f in enumerate(contador["ficheros"], start=1)}
    entrada = _crudo(pcap)
    for f in os.listdir(tmp):
        os.remove(os.path.join(tmp, f))
    os.rmdir(tmp)
    return contador, salidas, entrada


# Primera conexion: cierre con FIN en ambos sentidos en t=103; duration de Zeek
# = 3,0 (termina en el segundo FIN). Detras, un FIN retransmitido y el ACK
# final, que Zeek sigue contando en esta conexion.
primera = [_c(100.0, "S"), _s(100.5, "SA"), _c(101.0), _c(102.0, "FA"), _s(103.0, "FA"),
           _c(103.4, "FA"), _c(103.5)]
segunda = [_c(110.0, "S"), _s(110.5, "SA"), _c(111.0)]
CONEXIONES = [_conn(100.0, 3.0, "Cuno"), _conn(110.0, 1.0, "Cdos")]

# 1) Paquetes posteriores al cierre (FIN retransmitido, ACK final), fuera de
#    [ts, ts + duration], se quedan en la conexion que cierran
contador, salidas, entrada = _truncar(primera, CONEXIONES[:1], 1000)
assert salidas[1] == entrada, "los 7 paquetes, incluidos los 2 posteriores al cierre, en la primera conexion"
assert contador["paquetes_tcp_udp_sin_conexion"] == 0
print("OK: caso 1 (paquetes tras el cierre) - se quedan en la conexion que cierran")

# 2) Dos conexiones consecutivas en la misma 5-tupla: cada paquete en la suya
contador, salidas, entrada = _truncar(primera + segunda, CONEXIONES, 1000)
assert contador["num_ficheros"] == 2 and contador["conexiones_por_fichero"] == {1: 1, 2: 1}
assert salidas[1] == entrada[:7] and salidas[2] == entrada[7:], "cada paquete en su conexion"
assert contador["paquetes_tcp_udp_sin_conexion"] == contador["paquetes_ambiguos"] == 0
assert contador["conexiones_sin_paquetes"] == 0
print("OK: caso 2 (dos conexiones en la misma 5-tupla) - occ1 y occ2, cada paquete en la suya")

# 3) Paquete anterior a todas las conexiones de su 5-tupla: se cuenta y no se
#    escribe. A 1 us antes del ts entra por la tolerancia; a 2 us, no.
paquetes = [_c(99.999998, "S"), _c(99.999999, "S"), _c(100.0, "S"), _s(100.5, "SA")]
contador, salidas, entrada = _truncar(paquetes, [_conn(100.0, 0.5, "Cuno")], 1000)
assert contador["paquetes_tcp_udp_sin_conexion"] == 1
assert salidas[1] == entrada[1:]
print("OK: caso 3 (paquete anterior a toda conexion) - contado y no escrito; tolerancia de 1 us")

# 4) Conexion con menos de n paquetes pasa entera; la de mas, se corta a n
contador, salidas, entrada = _truncar(primera + segunda, CONEXIONES, 3)
assert salidas[1] == entrada[:3], "7 paquetes con n=3 -> los 3 primeros"
assert salidas[2] == entrada[7:], "3 paquetes con n=3 -> pasa entera"
assert contador["conexiones_truncadas"] == 1
print("OK: caso 4 (menos de n pasa entera, mas de n se corta)")

# 5) Caso real (172.16.0.1:49540, 2.a conexion de la 5-tupla): el SYN-ACK
#    esta escrito en el fichero ANTES que su SYN, y el SYN es 12 us anterior.
#    Zeek abre la conexion con el SYN-ACK (ts = el suyo) y le atribuye el SYN.
#    Con T = mayor timestamp visto, ambos van a la conexion que abre el
#    SYN-ACK; la conexion anterior no recibe el SYN.
anterior = [_c(100.0, "S"), _s(100.5, "SA"), _c(101.0), _c(102.0, "RA")]
desordenada = [_s(200.000012, "SA"), _c(200.000000, "S"), _c(200.0001), _c(200.0002, "PA")]
contador, salidas, entrada = _truncar(
    anterior + desordenada, [_conn(100.0, 2.0, "Cant"), _conn(200.000012, 0.0002, "Cdes")], 1000
)
assert salidas[1] == entrada[:4], "la conexion anterior no recibe el SYN"
assert salidas[2] == entrada[4:], "SYN-ACK y SYN en la conexion que abre el SYN-ACK, en orden de fichero"
assert contador["paquetes_tcp_udp_sin_conexion"] == 0
print("OK: caso 5 (SYN-ACK antes que su SYN, SYN 12 us anterior) - ambos en la conexion nueva")

# 6) Copia byte a byte: bytes, timestamps al microsegundo y wirelen originales.
#    ICMP va integro a occ1; la trama 802.3 (no IP) no se escribe.
icmp = Ether() / IP(src="10.0.0.9", dst="10.0.0.1") / ICMP()
icmp.time = 1499453402.500001
stp = Dot3(dst="01:80:c2:00:00:00") / LLC() / STP()
stp.time = 1499453402.600002
datos = [_tcp("10.0.0.1", "10.0.0.2", 5000, 389, 1499453402.963478 + i, "PA") / (b"\x30\x84" + bytes(40)) for i in range(3)]
conexion = "1499453402.963478\tCldap\t10.0.0.1\t5000\t10.0.0.2\t389\ttcp\t2.000000"
contador, salidas, entrada = _truncar([icmp, stp] + datos, [conexion], 1000)
assert salidas[1] == [entrada[0]] + entrada[2:], "ICMP y TCP identicos; 802.3 fuera"
assert contador["paquetes_no_ip"] == 1
print("OK: caso 6 (copia byte a byte) - bytes, timestamps y wirelen identicos; no IP descartado")
