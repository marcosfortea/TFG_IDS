"""Tests del constructor de ARFF del barrido (construir_arff) con datos sinteticos."""
import os
import shutil
import tempfile

import pandas as pd

from src.ml.prepare_weka import ErrorConstruccion, construir_arff

CAMPOS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration",
          "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]

# Referencia del pcap sintetico "p":
#   Cddos  ataque (L)                 Cdns   benigna (L)
#   Cexcl  EXCLUIDO/contiguo          Cfrag  UDP fragmentada (D2)
#   Cicmp  ICMP (D3)
REFERENCIA = [
    ("100.000001", "Cddos", "10.0.0.1", 1000, "10.0.0.2", 80, "tcp", "http", 1.5, 20, 11595, "RSTO", 6, 312, 4, 11800, "DDoS", ""),
    ("101.500000", "Cdns", "10.0.0.3", 2000, "10.0.0.4", 53, "udp", "dns", 0.02, 40, 80, "SF", 1, 68, 1, 108, "BENIGN", ""),
    ("102.000000", "Cexcl", "10.0.0.1", 1001, "10.0.0.2", 80, "tcp", "http", 1.0, 20, 11595, "RSTO", 6, 312, 4, 11800, "EXCLUIDO", "contiguo"),
    ("103.000000", "Cfrag", "10.0.0.5", 3000, "10.0.0.6", 88, "udp", "krb", 0.001, 3166, 554, "SF", 2, 3222, 2, 634, "BENIGN", ""),
    ("104.000000", "Cicmp", "10.0.0.7", 8, "10.0.0.8", 0, "icmp", "-", 0.5, 56, 56, "OTH", 2, 112, 2, 112, "BENIGN", ""),
]

# conn.log truncado con n = 1. Cfrag sale con el ts desplazado 2 us (como los
# Kerberos reales) y Cicmp entero (el truncador no corta ICMP).
TRUNCADO = {
    "Cddos": ("100.000001", "Tddos", "10.0.0.1", 1000, "10.0.0.2", 80, "tcp", "-", 0.0, 0, 0, "S0", 1, 60, 0, 0),
    "Cdns": ("101.500000", "Tdns", "10.0.0.3", 2000, "10.0.0.4", 53, "udp", "dns", 0.0, 40, 0, "S0", 1, 68, 0, 0),
    "Cexcl": ("102.000000", "Texcl", "10.0.0.1", 1001, "10.0.0.2", 80, "tcp", "-", 0.0, 0, 0, "S0", 1, 60, 0, 0),
    "Cfrag": ("103.000002", "Tfrag", "10.0.0.5", 3000, "10.0.0.6", 88, "udp", "krb", 0.0, 1583, 0, "S0", 1, 1611, 0, 0),
    "Cicmp": ("104.000000", "Ticmp", "10.0.0.7", 8, "10.0.0.8", 0, "icmp", "-", 0.5, 56, 56, "OTH", 2, 112, 2, 112),
}


def _conn_log(ruta, filas):
    cabecera = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-",
                "#path\tconn", "#fields\t" + "\t".join(CAMPOS)]
    with open(ruta, "w", encoding="utf-8") as f:
        f.write("\n".join(cabecera) + "\n")
        for fila in filas:
            f.write("\t".join(str(v) for v in fila) + "\n")
        f.write("#close\t2026-10-26-00-00-00\n")


class Escenario:
    """Directorio temporal con la referencia, las exclusiones y un log truncado."""

    def __init__(self, kerberos="excluir", truncado=None):
        self.dir = tempfile.mkdtemp()
        self.kerberos = kerberos
        ref = pd.DataFrame(REFERENCIA, columns=CAMPOS + ["label", "motivo"])
        ref[["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration",
             "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
             "label", "motivo"]].replace({"service": {"-": None}}).to_csv(
            os.path.join(self.dir, "p_labeled.csv"), index=False)
        exclusiones = [("p", "Cicmp", "no_truncable")]
        if kerberos == "excluir":
            exclusiones.append(("p", "Cfrag", "fragmentacion_ip"))
        pd.DataFrame(exclusiones, columns=["origen", "uid_ref", "motivo"]).to_csv(
            os.path.join(self.dir, "excl.csv"), index=False)
        _conn_log(os.path.join(self.dir, "p_n1_conn.log"),
                  list(TRUNCADO.values()) if truncado is None else truncado)
        self.construir("full")

    def construir(self, n, politica="abortar"):
        nombre = "full" if n == "full" else f"n{n}"
        return construir_arff(
            n, os.path.join(self.dir, f"{nombre}.arff"), os.path.join(self.dir, f"{nombre}_clave.csv"),
            pcaps=["p"], dir_labeled=self.dir, dir_zeek=self.dir, ruta_exclusiones=os.path.join(self.dir, "excl.csv"),
            ruta_clave_full=os.path.join(self.dir, "full_clave.csv"), politica_ausentes=politica,
            kerberos=self.kerberos)

    def arff(self, nombre):
        with open(os.path.join(self.dir, f"{nombre}.arff"), "rb") as f:
            return f.read()

    def borrar(self):
        shutil.rmtree(self.dir)


def _aborta(funcion, texto):
    try:
        funcion()
    except ErrorConstruccion as e:
        assert texto in str(e), f"se esperaba '{texto}' en: {e}"
    else:
        raise AssertionError(f"debia abortar ({texto})")


# 1) Emparejamiento exacto: L = Cddos, Cdns en orden de referencia, etiqueta de
#    referencia y caracteristicas del log truncado
e = Escenario()
clave = e.construir(1)
assert list(clave["uid_ref"]) == ["Cddos", "Cdns"]
assert list(clave["label"]) == ["DDoS", "BENIGN"]
assert list(clave["emparejamiento"]) == ["exacto", "exacto"]
assert list(clave["pkts_fuente"]) == [1, 1] and list(clave["pkts_ref"]) == [10, 2]
assert list(clave["completa"]) == [False, False] and list(clave["conn_state"]) == ["S0", "S0"]
filas_arff = e.arff("n1").decode().split("@data\n")[1].splitlines()
assert filas_arff == ["tcp,none,S0,0.0,0.0,0.0,1.0,60.0,0.0,0.0,DDoS",
                      "udp,dns,S0,0.0,40.0,0.0,1.0,68.0,0.0,0.0,BENIGN"], filas_arff
assert b"@relation ddos\n" in e.arff("n1") and b"@relation ddos\n" in e.arff("full")
print("OK: caso 1 (emparejamiento exacto) - orden y etiqueta de referencia, caracteristicas del truncado")

# 2) Fila EXCLUIDO emparejada y descartada; la fragmentada sobrante se descarta
#    porque su 5-tupla es de una conexion excluida por fragmentacion_ip
assert "Cexcl" not in set(clave["uid_ref"]) and "Cfrag" not in set(clave["uid_ref"])
print("OK: caso 2 (EXCLUIDO emparejada y descartada; sobrante con causa admitida descartada)")
e.borrar()

# 3) Tolerancia (D2 = "tolerancia"): Cfrag esta en L y se empareja en el paso 2
e = Escenario(kerberos="tolerancia")
clave = e.construir(1)
assert list(clave["uid_ref"]) == ["Cddos", "Cdns", "Cfrag"]
assert list(clave["emparejamiento"]) == ["exacto", "exacto", "tolerancia"]
print("OK: caso 3 (tolerancia) - Cfrag emparejada con |dif. ts| = 2 us")
e.borrar()

# 4) Ausente con cada politica: sin la fila de Cdns en el log truncado
sin_dns = [v for k, v in TRUNCADO.items() if k != "Cdns"]
e = Escenario(truncado=sin_dns)
_aborta(lambda: e.construir(1, politica="abortar"), "sin pareja en el log truncado")
clave = e.construir(1, politica="none")
fila = clave[clave["uid_ref"] == "Cdns"].iloc[0]
assert fila["emparejamiento"] == "none" and fila["conn_state"] == "NONE" and fila["pkts_fuente"] == 0
assert e.arff("n1").decode().split("@data\n")[1].splitlines()[1] == "udp,none,NONE,0.0,0.0,0.0,0.0,0.0,0.0,0.0,BENIGN"
print("OK: caso 4 (ausente) - 'abortar' aborta; 'none' escribe fila NONE con proto de referencia")
e.borrar()

# 5) Fila truncada sobrante sin causa admitida: aborta
extra = list(TRUNCADO.values()) + [("105.000000", "Textra", "10.0.0.9", 4000, "10.0.0.2", 80, "tcp", "-",
                                    0.0, 0, 0, "S0", 1, 60, 0, 0)]
e = Escenario(truncado=extra)
_aborta(lambda: e.construir(1), "sin pareja y sin causa admitida")
print("OK: caso 5 (sobrante sin causa) - aborta")
e.borrar()

# 6) Duplicado: la misma conexion dos veces en el log truncado
duplicado = list(TRUNCADO.values()) + [TRUNCADO["Cddos"]]
e = Escenario(truncado=duplicado)
_aborta(lambda: e.construir(1), "emparejamiento duplicado")
print("OK: caso 6 (duplicado) - aborta")
e.borrar()

# 7) Log truncado con las filas barajadas: ARFF y clave identicos
e = Escenario()
e.construir(1)
arff_ordenado = e.arff("n1")
with open(os.path.join(e.dir, "n1_clave.csv"), "rb") as f:
    clave_ordenada = f.read()
_conn_log(os.path.join(e.dir, "p_n1_conn.log"), list(reversed(list(TRUNCADO.values()))))
e.construir(1)
with open(os.path.join(e.dir, "n1_clave.csv"), "rb") as f:
    assert f.read() == clave_ordenada
assert e.arff("n1") == arff_ordenado
print("OK: caso 7 (log barajado) - ARFF y clave identicos byte a byte")

# 8) Invariantes frente a full: si cambia la referencia entre full y n, aborta
os.remove(os.path.join(e.dir, "full_clave.csv"))
_aborta(lambda: e.construir(1), "falta la clave de full")
print("OK: caso 8 (invariantes) - sin clave de full aborta")
e.borrar()
