"""Punto 1(ii) del prerregistro del 19/11 (docs/bitacora.md): el analisis LOO del 09/11 (J48, union 1:1, semilla 42,
N = 1..15 y "full", tres variantes de IC) con dos conjuntos de comportamiento: comportamiento_orig_bytes =
{orig_bytes} y comportamiento_resto = {resp_bytes, orig_pkts, resp_pkts}. El contexto no cambia: se toman sus filas
de results/def_loo/def_ic95.csv (congeladas; se comprueba su SHA-256 contra la bitacora).
ANALISIS POSTERIOR a los resultados de LOIC.

Reutiliza analisis_loo, redirigiendo cache y ARFF a directorios nuevos (results/def_loo_p1/, prueba_fase1/loeo_analisis_p1/):
results/def_loo/ y los ARFF del analisis congelado no se tocan. Antes de nada, control: con el codigo generalizado, el
comportamiento de cuatro atributos en N = 3 y 4 debe reproducir byte a byte los ARFF y la matriz del 09/11.

Desde la raiz: python -m src.validation.analisis_p1"""
import hashlib
import os
import re
import subprocess

import pandas as pd

from src.ml.barrido_weka import WEKA_JAR
from src.validation import analisis_loo as A
from src.validation.figuras_loo import c, escribir_tabla, ic as fmt_ic
from src.validation.piloto_contexto_n import parsear_salida_weka

SALIDA = "results/def_loo_p1"
DIR_ARFF_P1 = "prueba_fase1/loeo_analisis_p1"
DIR_ARFF_09_11 = "prueba_fase1/loeo_analisis"
NUEVOS = ("comportamiento_orig_bytes", "comportamiento_resto")
SHA_DEF_IC95 = "cff98c93a7552ce996d7eb885d66dbf42299393d8bce31462617c4068c8a379f"  # bitacora, congelacion 09/11
N_REFERENCIA_ARBOL = 4  # N* del 09/11, si el N* de (a) del conjunto no esta definido


def sha256(ruta):
    return hashlib.sha256(open(ruta, "rb").read()).hexdigest()


def control():
    """El codigo generalizado reproduce el 09/11 para el comportamiento de cuatro atributos (N = 3 y 4)."""
    A.CONJUNTOS = ("comportamiento",)
    df, _ = A.ejecutar_loo(f"{SALIDA}/control_comportamiento_n3_n4.csv", A.DEFINITIVAS, "union", [3, 4])
    ref = pd.read_csv(f"{A.DIR_DEF.replace('_p1', '')}/def_loo_j48.csv", dtype=str)  # texto exacto: pandas redondea el ultimo decimal de un float
    ref = ref[(ref.conjunto == "comportamiento") & ref.N.isin(["3", "4"])].reset_index(drop=True)
    nuevo = df.assign(N=df["N"].astype(str)).reset_index(drop=True)
    cols = ["conjunto", "N", "pliegue", "ejecucion_test", "TP", "FN", "FP", "TN", "MCC"]
    assert ref[cols].astype(str).equals(nuevo[cols].astype(str)), "control: matriz/MCC distintos de def_loo_j48.csv"
    for n in (3, 4):
        for e in A.DEFINITIVAS:
            for parte in (f"train_sin_{e}", f"test_{e}"):
                f = f"j48_union_comportamiento_n{n}_{parte}.arff"
                a, b = open(f"{DIR_ARFF_09_11}/{f}", "rb").read(), open(f"{DIR_ARFF_P1}/{f}", "rb").read()
                # la cabecera lleva @relation con el mismo nombre: deben ser identicos byte a byte
                assert a == b, f"control: ARFF distinto: {f}"
    print("CONTROL OK: matriz, MCC y ARFF del comportamiento de 4 atributos (N = 3, 4) identicos a los del 09/11")


def arbol_y_matriz(conjunto, n, fuera):
    base = f"{DIR_ARFF_P1}/j48_union_{conjunto}_n{n}"
    r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR, "weka.classifiers.trees.J48",
                        "-t", f"{base}_train_sin_{fuera}.arff", "-T", f"{base}_test_{fuera}.arff"],
                       capture_output=True, text=True)
    m = parsear_salida_weka(r.stdout, r.stderr)
    arbol = r.stdout.split("J48 pruned tree", 1)[1].split("Time taken to build model", 1)[0].strip()
    return arbol, int(re.search(r"Number of Leaves\s*:\s*(\d+)", arbol).group(1)), m


def divisiones(arbol):
    """[(atributo, umbral)] de todas las divisiones del arbol, en orden de aparicion, sin repetir."""
    vistas = []
    for linea in arbol.splitlines()[2:]:
        m = re.match(r"^[| ]*(\w+) (<=|>|=) (\S+?)(:|$)", linea)
        if m and (m.group(1), m.group(3)) not in vistas:
            vistas.append((m.group(1), m.group(3)))
    return vistas


def arboles(conjunto, n, loo_union):
    os.makedirs(f"{SALIDA}/arboles", exist_ok=True)
    filas = []
    for k, e in enumerate(A.DEFINITIVAS, start=1):
        arbol, hojas, m = arbol_y_matriz(conjunto, n, e)
        esp = loo_union[(loo_union.conjunto == conjunto) & (loo_union.N.astype(str) == str(n)) & (loo_union.ejecucion_test == e)].iloc[0]
        if (m["tp"], m["fn"], m["fp"], m["tn"]) != (esp.TP, esp.FN, esp.FP, esp.TN):
            raise RuntimeError(f"{conjunto} N={n} {e}: la matriz reentrenada no coincide con la del LOO")
        open(f"{SALIDA}/arboles/{conjunto}_n{n}_{e}.txt", "w", encoding="utf-8", newline="\n").write(arbol + "\n")
        div = divisiones(arbol)
        filas.append({"pliegue": k, "ejecucion_test": e, "atributo_raiz": div[0][0] if div else "(una hoja)",
                      "umbral_raiz": div[0][1] if div else "", "hojas": hojas,
                      "divisiones": "; ".join(f"{a} {t}" for a, t in div), "TP": m["tp"], "FN": m["fn"], "FP": m["fp"], "TN": m["tn"]})
    return pd.DataFrame(filas)


def main():
    assert sha256("results/def_loo/def_ic95.csv") == SHA_DEF_IC95, "def_ic95.csv no coincide con la congelacion del 09/11"
    A.DIR_DEF, A.DIR_ARFF = SALIDA, DIR_ARFF_P1
    os.makedirs(SALIDA, exist_ok=True)
    control()

    A.CONJUNTOS = NUEVOS
    salidas = {m: A.ejecutar_loo(f"{SALIDA}/p1_loo_{m}.csv", A.DEFINITIVAS, m) for m in A.METODOS}
    pd.concat([s[1] for s in salidas.values()], ignore_index=True).to_csv(f"{SALIDA}/p1_tamanos.csv", index=False, lineterminator="\n")

    filas = []
    for nombre, (metodo, tipo_ic) in A.VARIANTES.items():
        loo, tam = salidas[metodo]
        filas += A.filas_ic(loo, tam[tam["muestreo"] == metodo], metodo, tipo_ic)
    ic_df = pd.DataFrame(filas)
    ic_df.to_csv(f"{SALIDA}/p1_ic95.csv", index=False, lineterminator="\n")

    congelado = pd.read_csv("results/def_loo/def_ic95.csv", dtype={"N": str})
    filas_n, nstar = [], {}
    for nombre, (metodo, tipo_ic) in A.VARIANTES.items():
        ctx = congelado[(congelado.muestreo == metodo) & (congelado.ic == tipo_ic) & (congelado.conjunto == "contexto")]
        for s in NUEVOS:
            comp = ic_df[(ic_df.muestreo == metodo) & (ic_df.ic == tipo_ic) & (ic_df.conjunto == s)].assign(conjunto="comportamiento")
            tabla, ns = A.calcular_nstar(pd.concat([comp.assign(N=comp["N"].astype(str)), ctx]))
            nstar[(nombre, s)] = ns
            for n, inf, sup, c1, c2, cum in tabla:
                filas_n.append({"variante": nombre, "conjunto": s, "nstar": "no definido" if ns is None else ns, "N": n,
                                "ic95_inf_comportamiento": repr(inf), "ic95_sup_contexto": repr(sup),
                                "cumple_comportamiento": c1, "cumple_contexto": c2, "cumple_ambos": cum})
    pd.DataFrame(filas_n).to_csv(f"{SALIDA}/p1_nstar.csv", index=False, lineterminator="\n")
    print({f"{v}|{s}": n for (v, s), n in nstar.items()})

    # tablas para la memoria (coma decimal, 3 decimales)
    principal = ic_df[(ic_df.muestreo == "union") & (ic_df.ic == "t7")].assign(N=lambda d: d["N"].astype(str)).set_index(["conjunto", "N"])
    ns_txt = {"orig_bytes": "comportamiento_orig_bytes", "resto": "comportamiento_resto"}
    t = pd.DataFrame([{"N": "completo" if n == "full" else n,
                       **{f"{k}: media [IC95]": fmt_ic(*principal.loc[(s, str(n))][["media", "ic95_inf", "ic95_sup"]].astype(float))
                          for k, s in ns_txt.items()}} for n in A.REJILLA_N])
    escribir_tabla("p1_tabla_mcc_por_n", t, SALIDA)
    t = pd.DataFrame([{"Conjunto": s, "Variante": v, "N*": "no definido" if nstar[(v, s)] is None else nstar[(v, s)],
                       "Límite superior IC95 del contexto en N*": "" if nstar[(v, s)] is None else c(
                           float(congelado[(congelado.muestreo == A.VARIANTES[v][0]) & (congelado.ic == A.VARIANTES[v][1]) &
                                           (congelado.conjunto == "contexto") & (congelado.N == str(nstar[(v, s)]))].ic95_sup.iloc[0]))}
                      for s in NUEVOS for v in A.VARIANTES])
    escribir_tabla("p1_tabla_nstar", t, SALIDA)

    loo_union = salidas["union"][0]
    resumen = []
    for s in NUEVOS:
        n = nstar[("a_union_t7", s)] or N_REFERENCIA_ARBOL
        df = arboles(s, n, loo_union)
        df.insert(0, "conjunto", s)
        df.insert(1, "N", n)
        df.to_csv(f"{SALIDA}/p1_arboles_{s}_n{n}.csv", index=False, lineterminator="\n")
        resumen.append(df.drop(columns=["TP", "FN", "FP", "TN"]))
    escribir_tabla("p1_tabla_arboles", pd.concat(resumen, ignore_index=True), SALIDA)
    print("hecho")


if __name__ == "__main__":
    main()
