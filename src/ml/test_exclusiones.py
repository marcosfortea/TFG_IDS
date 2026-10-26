import pandas as pd

from src.capture.pcap_truncator import _clave_conn
from src.ml.exclusiones import calcular_exclusiones

# Referencia sintetica: dos UDP a :88 (una con 5-tupla fragmentada), una TCP con
# la misma pareja de IPs, un ICMP BENIGN y un ICMP EXCLUIDO.
REF = pd.DataFrame({
    "uid":       ["Cfrag", "Cudp", "Ctcp", "Cicmp", "Cicmp_excl"],
    "id.orig_h": ["10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.9", "172.16.0.1"],
    "id.orig_p": [5000.0, 5001.0, 5000.0, 8.0, 3.0],
    "id.resp_h": ["10.0.0.2", "10.0.0.2", "10.0.0.2", "10.0.0.1", "192.168.10.8"],
    "id.resp_p": [88.0, 88.0, 88.0, 0.0, 1.0],
    "proto":     ["udp", "udp", "tcp", "icmp", "icmp"],
    "label":     ["BENIGN", "BENIGN", "BENIGN", "BENIGN", "EXCLUIDO"],
})
# Fragmentadas: la UDP 5000<->88 y, para comprobar que solo cuenta UDP, la
# misma pareja en TCP
FRAGMENTADAS = {
    _clave_conn("udp", "10.0.0.1", 5000, "10.0.0.2", 88),
    _clave_conn("tcp", "10.0.0.1", 5000, "10.0.0.2", 88),
}


def _filas(**opciones):
    excl = calcular_exclusiones(REF, "pcap", FRAGMENTADAS, **opciones)
    assert list(excl.columns) == ["origen", "uid_ref", "motivo"]
    assert (excl["origen"] == "pcap").all()
    return sorted(zip(excl["uid_ref"], excl["motivo"]))


# 1) D2 excluir + D3 excluir: la UDP fragmentada y el ICMP no EXCLUIDO
assert _filas(kerberos="excluir", no_tcp_udp="excluir") == [("Cfrag", "fragmentacion_ip"), ("Cicmp", "no_truncable")]
print("OK: caso 1 (excluir/excluir) - UDP fragmentada y no TCP/UDP no EXCLUIDO")

# 2) D2 tolerancia: no se excluye por fragmentacion
assert _filas(kerberos="tolerancia", no_tcp_udp="excluir") == [("Cicmp", "no_truncable")]
print("OK: caso 2 (D2 tolerancia) - no excluye por fragmentacion")

# 3) D3 mantener: no se excluye lo que no es TCP/UDP
assert _filas(kerberos="excluir", no_tcp_udp="mantener") == [("Cfrag", "fragmentacion_ip")]
print("OK: caso 3 (D3 mantener) - no excluye lo que no es TCP/UDP")

# 4) Opciones desconocidas: error, no se interpretan en silencio
for opciones in ({"kerberos": "otra"}, {"no_tcp_udp": "otra"}):
    try:
        calcular_exclusiones(REF, "pcap", FRAGMENTADAS, **opciones)
    except ValueError:
        pass
    else:
        raise AssertionError(f"debia fallar con {opciones}")
print("OK: caso 4 - opcion desconocida lanza ValueError")
