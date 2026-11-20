"""Serie 2b (inundacion con curl): analisis prerregistrados en 6c499ed, aclaracion cd6c2e6 y confirmacion 83776a7
(docs/bitacora.md, 19/11). Confirmado por Direccion el 20/11: t(0,975; 3) = 3,182446.

  modelo : (i) "modelo ya entrenado". J48 entrenado con las 8 definitivas (union 1:1, semilla 42), N = 4,
           comportamiento (orig_bytes, resp_bytes, orig_pkts, resp_pkts), aplicado a TODOS los flujos de cada
           ejecucion de 2b (sin muestrear, truncados a N = 4, etiquetados por papel). Se informa del porcentaje de
           flujos predichos como ataque por clase y por ejecucion; sin_datos y otro aparte.
  loo    : (ii) LOO con 4 pliegues (las 4 ejecuciones de 2b), mismos conjuntos que el 09/11 (comportamiento y contexto
           con N = min(N, 3)), N = 1..15 y "full", J48 por defecto, muestreo 1:1 de la union con semilla 42, MCC desde
           la matriz, IC95 = media +- 3,182446*sd/sqrt(4) y el mismo criterio de N* (variante principal).

No se anade ningun otro analisis, umbral ni variante. Reutiliza analisis_loo (el codigo del 09/11); la cache y los ARFF van
a directorios nuevos. Desde la raiz: python -m src.validation.analisis_2b modelo | loo"""
import subprocess
import sys

import pandas as pd

from src.labeling.muestreo_1a1 import muestreo_1a1
from src.ml.arff_fase2 import arff_fase2
from src.ml.barrido_weka import WEKA_JAR
from src.validation import analisis_loo as A
from src.validation.figuras_loo import c, escribir_tabla, ic as fmt_ic
from src.validation.piloto_contexto_n import SEMILLA, parsear_salida_weka

SALIDA = "results/ataque2b"
DIR_ARFF = "prueba_fase1/loeo_analisis_2b"  # sin git
EJEC_2B = [f"2b_{k}" for k in range(1, 5)]


def modelo():
    A.DIR_ARFF = DIR_ARFF
    datos8 = A.cargar_datos(A.DEFINITIVAS, [4])
    train = muestreo_1a1(pd.concat([datos8[(e, 4)] for e in A.DEFINITIVAS]), semilla=SEMILLA)
    ruta_train = f"{DIR_ARFF}/modelo8_n4_train.arff"
    arff_fase2(train, ruta_train, relacion="def_1-8_n4_comportamiento", conjunto="comportamiento")
    print(f"entrenamiento: {len(train)} filas ({train['clase'].value_counts().to_dict()})")

    otros = pd.read_csv(f"{SALIDA}/resumen_etiquetado_2b_numerico.csv").set_index("ejecucion")
    filas = []
    for e in EJEC_2B:
        d = A.cargar_datos([e], [4])[(e, 4)]  # solo ataque y legitimo, todos, sin muestrear
        ruta_test = f"{DIR_ARFF}/{e}_n4_test.arff"
        arff_fase2(d, ruta_test, relacion=f"{e}_n4_comportamiento", conjunto="comportamiento")
        r = subprocess.run(["java", "-Duser.language=en", "-Duser.country=US", "-cp", WEKA_JAR, "weka.classifiers.trees.J48",
                            "-t", ruta_train, "-T", ruta_test], capture_output=True, text=True)
        if e == EJEC_2B[0]:
            open(f"{SALIDA}/modelo_ya_entrenado_weka_salida_{e}.txt", "w", encoding="utf-8", newline="\n").write(r.stdout)
        m = parsear_salida_weka(r.stdout, r.stderr)
        tp, fn, fp, tn = m["tp"], m["fn"], m["fp"], m["tn"]
        assert tp + fn == (d["clase"] == "ataque").sum() and fp + tn == (d["clase"] == "legitimo").sum(), "la matriz no suma las clases"
        filas.append({"ejecucion": e, "flujos_ataque": tp + fn, "flujos_legitimos": fp + tn, "TP": tp, "FN": fn, "FP": fp, "TN": tn,
                      "pct_ataque_predicho_ataque": 100 * tp / (tp + fn), "pct_legitimo_predicho_ataque": 100 * fp / (fp + tn),
                      "sin_datos": int(otros.loc[e, "sin_datos"]), "otro": int(otros.loc[e, "otro"])})
        print(filas[-1], flush=True)
    df = pd.DataFrame(filas)
    df.to_csv(f"{SALIDA}/modelo_ya_entrenado_numerico.csv", index=False, lineterminator="\n")
    t = pd.DataFrame([{"Ejecución": f.ejecucion, "Flujos de ataque": f.flujos_ataque, "Flujos legítimos": f.flujos_legitimos,
                       "Ataque predicho como ataque (%)": f"{c(f.pct_ataque_predicho_ataque, 1)} ({f.TP} de {f.flujos_ataque})",
                       "Legítimo predicho como ataque (%)": f"{c(f.pct_legitimo_predicho_ataque, 1)} ({f.FP} de {f.flujos_legitimos})",
                       "sin_datos (aparte)": f.sin_datos, "otro (aparte)": f.otro} for f in df.itertuples()])
    escribir_tabla("modelo_ya_entrenado", t, SALIDA)
    print(open(f"{SALIDA}/modelo_ya_entrenado.md", encoding="utf-8").read())


def loo():
    A.DIR_DEF, A.DIR_ARFF = f"{SALIDA}/loo", DIR_ARFF
    df, tam = A.ejecutar_loo(f"{A.DIR_DEF}/loo_2b_j48.csv", EJEC_2B, "union")
    tam.to_csv(f"{A.DIR_DEF}/loo_2b_tamanos.csv", index=False, lineterminator="\n")
    ic_df = pd.DataFrame(A.filas_ic(df, tam, "union", "t3"))  # IC t simple, T_975[3] = 3,182446
    ic_df.to_csv(f"{A.DIR_DEF}/loo_2b_ic95.csv", index=False, lineterminator="\n")
    tabla, nstar = A.calcular_nstar(ic_df)
    pd.DataFrame([{"nstar": "no definido" if nstar is None else nstar, "N": n, "ic95_inf_comportamiento": repr(inf),
                   "ic95_sup_contexto": repr(sup), "cumple_comportamiento": c1, "cumple_contexto": c2, "cumple_ambos": cum}
                  for n, inf, sup, c1, c2, cum in tabla]).to_csv(f"{A.DIR_DEF}/loo_2b_nstar.csv", index=False, lineterminator="\n")
    ic_df = ic_df.assign(N=ic_df["N"].astype(str)).set_index(["conjunto", "N"])
    t = pd.DataFrame([{"N": "completo" if n == "full" else n,
                       "Comportamiento: media [IC95]": fmt_ic(*ic_df.loc[("comportamiento", str(n))][["media", "ic95_inf", "ic95_sup"]].astype(float)),
                       "Contexto: media [IC95]": fmt_ic(*ic_df.loc[("contexto", str(n))][["media", "ic95_inf", "ic95_sup"]].astype(float))}
                      for n in A.REJILLA_N])
    escribir_tabla("loo_2b_mcc_por_n", t, SALIDA)
    print(f"\nN* (variante principal, t(3) = 3,182446): {'no definido' if nstar is None else nstar}")
    if nstar is None:
        print(f"  en el ultimo N de la rejilla (full): comportamiento {'cumple' if tabla[-1][3] else 'NO cumple'}, "
              f"contexto {'cumple' if tabla[-1][4] else 'NO cumple'}")
    print(open(f"{SALIDA}/loo_2b_mcc_por_n.md", encoding="utf-8").read())
    return nstar


if __name__ == "__main__":
    {"modelo": modelo, "loo": loo}[sys.argv[1]]()
