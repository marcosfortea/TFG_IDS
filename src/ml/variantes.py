"""ARFF de una variante de caracteristicas, derivados con el filtro
RemoveByName de Weka 3.8.6 a partir de los ARFF ya validados (no con codigo
propio):

    java -cp <weka.jar> weka.filters.unsupervised.attribute.RemoveByName
         -E "^(orig_ip_bytes|resp_ip_bytes)$" -i <arff original> -o <arff derivado>

Cada ARFF derivado se comprueba (y se aborta si algo falla):
  a) atributos = los originales sin los excluidos, en el mismo orden;
  b) numero de instancias y recuento por clase;
  c) mismo orden de filas y misma clase fila a fila que el CSV de clave, y
     mismos valores que el ARFF original en los atributos que se conservan;
  d) (en main) los derivados de full y n=100000 son identicos byte a byte.

Uso desde la raiz del repo: python -m src.ml.variantes [variante]"""
import hashlib
import os
import re
import subprocess
import sys

import pandas as pd

from src.ml.barrido_weka import WEKA_JAR
from src.ml.config_barrido import REJILLA_N, VARIANTE_PRINCIPAL, VARIANTES
from src.ml.weka_schema import ATRIBUTOS_NUMERICOS, DOMINIO_CLASE

ATRIBUTOS_ORIGINALES = ["proto", "service", "conn_state", *ATRIBUTOS_NUMERICOS, "class"]
TOTALES_ESPERADOS = {"total": 154349, "DDoS": 94614, "BENIGN": 59735}


class ErrorVariante(RuntimeError):
    """Falla una comprobacion de un ARFF derivado."""


def comando_filtro(entrada, salida, excluidas):
    patron = "^(" + "|".join(re.escape(a) for a in excluidas) + ")$"
    return ["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR,
            "weka.filters.unsupervised.attribute.RemoveByName", "-E", patron, "-i", entrada, "-o", salida]


def derivar(entrada, salida, excluidas):
    """Aplica el filtro de Weka. Devuelve el comando ejecutado."""
    os.makedirs(os.path.dirname(salida), exist_ok=True)
    if os.path.exists(salida):
        os.remove(salida)
    cmd = comando_filtro(entrada, salida, excluidas)
    r = subprocess.run(cmd, capture_output=True, text=True)
    # Con Java 17, Weka imprime siempre en stderr una InaccessibleObjectException
    # al cargar su gestor de paquetes; es inocua (bitacora, 29/09). Cualquier
    # otra excepcion es un fallo.
    otras = [l for l in (r.stdout + r.stderr).splitlines()
             if "Exception" in l and "InaccessibleObjectException" not in l]
    if r.returncode != 0 or otras or not os.path.exists(salida):
        raise ErrorVariante(f"el filtro de Weka fallo con {entrada}:\n{r.stdout}\n{r.stderr}")
    with open(salida, encoding="utf-8") as f:
        if not f.readline().lower().startswith("@relation"):
            raise ErrorVariante(f"{salida} no empieza por @relation")
    return cmd


def _sin_comillas(valor):
    valor = valor.strip()
    return valor[1:-1] if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in "'\"" else valor


def leer_arff(ruta):
    """(relacion, nombres de atributos, filas como listas de cadenas)."""
    relacion, atributos, filas, en_datos = None, [], [], False
    with open(ruta, encoding="utf-8") as f:
        for linea in f:
            linea = linea.strip()
            if not linea or linea.startswith("%"):
                continue
            if en_datos:
                filas.append([_sin_comillas(v) for v in linea.split(",")])
            elif linea.lower().startswith("@relation"):
                relacion = linea.split(None, 1)[1]
            elif linea.lower().startswith("@attribute"):
                atributos.append(_sin_comillas(linea.split(None, 2)[1]))
            elif linea.lower().startswith("@data"):
                en_datos = True
    return relacion, atributos, filas


def comprobar(ruta_derivado, ruta_original, ruta_clave, excluidas, totales=None):
    """Comprobaciones a), b) y c). Devuelve un resumen; ErrorVariante si falla algo."""
    _, atributos, filas = leer_arff(ruta_derivado)
    _, atributos_orig, filas_orig = leer_arff(ruta_original)

    # a) atributos
    esperados = [a for a in atributos_orig if a not in excluidas]
    if atributos != esperados:
        raise ErrorVariante(f"{ruta_derivado}: atributos {atributos}, se esperaban {esperados}")
    if any(a in atributos for a in excluidas) or not ({"orig_bytes", "resp_bytes"} - set(excluidas)) <= set(atributos):
        raise ErrorVariante(f"{ruta_derivado}: atributos excluidos presentes o faltan orig_bytes/resp_bytes")

    # b) instancias y recuento por clase
    clave = pd.read_csv(ruta_clave, usecols=["label"])
    clases = [f[-1] for f in filas]
    recuento = pd.Series(clases).value_counts().to_dict()
    if len(filas) != len(clave) or (totales and (len(filas) != totales["total"] or
                                                 any(recuento.get(c, 0) != totales[c] for c in DOMINIO_CLASE))):
        raise ErrorVariante(f"{ruta_derivado}: {len(filas)} instancias {recuento}; clave {len(clave)}; esperado {totales}")

    # c) orden y clase fila a fila frente a la clave; valores frente al original
    distintas = sum(a != b for a, b in zip(clases, clave["label"]))
    if distintas:
        raise ErrorVariante(f"{ruta_derivado}: {distintas} filas con clase distinta de la clave")
    indices = [atributos_orig.index(a) for a in atributos]
    numericos = {i for i, a in enumerate(atributos) if a in ATRIBUTOS_NUMERICOS}
    for k, (fila, original) in enumerate(zip(filas, filas_orig)):
        for i, j in enumerate(indices):
            a, b = fila[i], original[j]
            iguales = round(float(a), 6) == round(float(b), 6) if i in numericos else a == b
            if not iguales:
                raise ErrorVariante(f"{ruta_derivado}: fila {k + 1}, atributo {atributos[i]}: {a!r} frente a {b!r}")
    return {"atributos": len(atributos) - 1, "instancias": len(filas), "por_clase": recuento}


def sha256(ruta):
    return hashlib.sha256(open(ruta, "rb").read()).hexdigest()


if __name__ == "__main__":
    variante = sys.argv[1] if len(sys.argv) > 1 else VARIANTE_PRINCIPAL
    config = VARIANTES[variante]
    if not config["excluidas"]:
        raise SystemExit(f"la variante {variante} no excluye atributos: no hay nada que derivar")
    for n in [*REJILLA_N, "full", 100000]:
        nombre = "full" if n == "full" else f"n{n}"
        original = f"data/weka/ddos_{nombre}.arff"
        derivado = f"{config['dir_arff']}/ddos_{nombre}.arff"
        derivar(original, derivado, config["excluidas"])
        r = comprobar(derivado, original, f"data/weka/ddos_{nombre}_clave.csv", config["excluidas"], TOTALES_ESPERADOS)
        print(f"{derivado}: {r['atributos']} atributos + clase, {r['instancias']} instancias {r['por_clase']} "
              f"sha256={sha256(derivado)}", flush=True)

    full, n100000 = f"{config['dir_arff']}/ddos_full.arff", f"{config['dir_arff']}/ddos_n100000.arff"
    if open(full, "rb").read() != open(n100000, "rb").read():
        raise SystemExit("PARADA: los derivados de full y n=100000 no son identicos byte a byte")
    print("d) derivados de full y n=100000 identicos byte a byte")
    print("comando:", subprocess.list2cmdline(comando_filtro("data\\weka\\ddos_n{n}.arff",
                                                            f"{config['dir_arff']}\\ddos_n{{n}}.arff".replace("/", "\\"),
                                                            config["excluidas"])))
