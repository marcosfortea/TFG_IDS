"""Figuras y tablas de LOIC para la memoria, desde los resultados CONGELADOS de results/def_loo/.

No relanza ningun modelo ni analisis: solo lee los CSV congelados (SHA-256 en la bitacora, 09/11) y, para la
figura b (EXPLORATORIA), los conn.log truncados a N = 4 que ya estan en data/zeek/ (a traves de cargar_datos,
que los reutiliza). Si alguna cifra de control no cuadra, lanza AssertionError y no escribe nada.

Uso: python -m src.validation.figuras_loo
"""
import contextlib
import io
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

R = "results/def_loo"
FIG, TAB = f"{R}/figuras", f"{R}/tablas"
NS = [str(i) for i in range(1, 16)] + ["full"]
ETIQUETA_N = {n: ("completo" if n == "full" else n) for n in NS}
DATOS_B = f"{FIG}/fig_orig_bytes_n4_EXPLORATORIO_datos.csv"


def c(x, dec=3):
    """Numero con coma decimal; sin '-0,000'."""
    s = f"{round(float(x), dec):.{dec}f}"
    s = s[1:] if s.startswith("-") and float(s) == 0 else s
    return s.replace(".", ",").replace("-", "−")  # coma decimal y signo menos tipografico


def ic(media, inf, sup):
    return f"{c(media)} [{c(inf)}; {c(sup)}]"


def escribir_tabla(nombre, df, directorio=TAB):
    """CSV (separador ';' porque la coma es el decimal) y Markdown, LF."""
    df.to_csv(f"{directorio}/{nombre}.csv", sep=";", index=False, encoding="utf-8", lineterminator="\n")
    filas = ["| " + " | ".join(df.columns) + " |", "|" + "|".join("---" for _ in df.columns) + "|"]
    filas += ["| " + " | ".join(str(v) for v in r) + " |" for r in df.itertuples(index=False)]
    with open(f"{directorio}/{nombre}.md", "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(filas) + "\n")


def leer():
    n_str = {"N": str}
    return dict(
        ic95=pd.read_csv(f"{R}/def_ic95.csv", dtype=n_str),
        nstar=pd.read_csv(f"{R}/def_nstar.csv", dtype=n_str),
        j48=pd.read_csv(f"{R}/def_loo_j48.csv", dtype=n_str),
        rf=pd.read_csv(f"{R}/def_loo_rf_nstar.csv", dtype=n_str),
        tam=pd.read_csv(f"{R}/def_loo_tamanos.csv", dtype=n_str),
        ctx3=pd.read_csv(f"{R}/exploratorio/contexto_n3_por_pliegue.csv"),
    )


def principal(d):
    p = d["ic95"]
    p = p[(p.muestreo == "union") & (p.ic == "t7")].set_index(["conjunto", "N"])
    return p


def comprobar(d):
    """Cifras de control del encargo; AssertionError si algo no cuadra."""
    ns = d["nstar"]
    assert (ns.nstar == 4).all(), "N* != 4 en alguna variante"
    sup = {v: round(g[g.N == "4"].ic95_sup_contexto.iloc[0], 3) for v, g in ns.groupby("variante")}
    assert sup == {"a_union_t7": 0.023, "b_union_bf": 0.057, "c_por_ejecucion_t7": 0.060}, sup
    p = principal(d)
    r = lambda *k: tuple(round(p.loc[k][x], 3) for x in ("media", "ic95_inf", "ic95_sup"))
    assert r("comportamiento", "3") == (0.176, 0.167, 0.185), r("comportamiento", "3")
    for n in NS[2:]:
        assert r("contexto", n) == (-0.052, -0.126, 0.023), (n, r("contexto", n))
    print("controles OK: N*=4 x3; sup contexto", sup, "; comp N=3", r("comportamiento", "3"), "; ctx N>=3", r("contexto", "3"))


def serie_escenario(d):
    p = principal(d)
    return {conj: {n: tuple(p.loc[(conj, n)][["media", "ic95_inf", "ic95_sup"]]) for n in NS}
            for conj in ("comportamiento", "contexto")}


def serie_cicids():
    """CICIDS2017 (results/apartado1): J48, 10x10, comportamiento y contexto_8, IC95 corregido."""
    m = pd.read_csv("results/apartado1/c_modelos_por_n.csv", dtype={"n": str})
    m = m[m.clasificador == "j48"]
    return {conj: {r.n: (r.mcc_media, r.mcc_ic_inf, r.mcc_ic_sup) for r in m[m.conjunto == nombre].itertuples()}
            for conj, nombre in (("comportamiento", "comportamiento"), ("contexto", "contexto_8"))}


def panel_mcc(ax, serie, nstar=None, titulo=None, ylabel=True):
    """MCC medio frente a N con barras de IC95; mismo estilo en todos los paneles."""
    x = list(range(1, 16)) + [17]  # hueco antes de «completo»
    for conj, dx, mk, ls, fc, etq in (("comportamiento", -0.12, "o", "-", "black", "Comportamiento"),
                                      ("contexto", 0.12, "s", "--", "white", "Contexto")):
        f = [serie[conj][n] for n in NS]
        media = [v[0] for v in f]
        ax.errorbar([i + dx for i in x], media, yerr=[[v[0] - v[1] for v in f], [v[2] - v[0] for v in f]],
                    color="black", marker=mk, mfc=fc, mec="black", ls=ls, lw=1.2, ms=5, capsize=3, elinewidth=0.9,
                    label=etq)
    ax.axhline(0.90, color="dimgray", ls=":", lw=1.2)
    ax.axhline(0.10, color="dimgray", ls="-.", lw=1.2)
    ax.text(17.6, 0.90, "0,90", va="bottom", ha="right", fontsize=9, color="dimgray")
    ax.text(17.6, 0.10, "0,10", va="bottom", ha="right", fontsize=9, color="dimgray")
    if nstar is not None:
        ax.axvline(nstar, color="gray", ls="--", lw=0.8)
        ax.annotate(f"N* = {nstar}", xy=(nstar, 0.5), xytext=(nstar + 0.25, 0.5), fontsize=10, va="center")
    ax.set_xticks(x, [ETIQUETA_N[n] for n in NS], fontsize=8)
    ax.set_xlim(0.4, 17.7)
    ax.set_ylim(-0.2, 1.05)
    ax.set_yticks([-0.2, 0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: c(v, 1)))
    ax.set_xlabel("Paquetes por flujo (N)")
    if ylabel:
        ax.set_ylabel("MCC medio")
    if titulo:
        ax.set_title(titulo, fontsize=10)
    ax.grid(axis="y", alpha=0.25)


def fig_a(d):
    fig, ax = plt.subplots(figsize=(7.2, 4.4))
    panel_mcc(ax, serie_escenario(d), nstar=4)
    ax.legend(loc="center right", frameon=True)
    fig.tight_layout()
    guardar(fig, "fig_mcc_por_n")


def fig_dos_paneles(d):
    """Figura para 6.1-6.2: CICIDS2017 y escenario, mismo estilo y mismo eje Y."""
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(12.5, 4.6), sharey=True)
    panel_mcc(a1, serie_cicids(), titulo="CICIDS2017 (validación cruzada 10×10, IC95 corregido)")
    panel_mcc(a2, serie_escenario(d), nstar=4, titulo="Escenario (leave-one-execution-out, IC95 con t(7))", ylabel=False)
    a2.legend(loc="center right", frameon=True)
    fig.tight_layout()
    guardar(fig, "fig_mcc_por_n_dos_paneles")


def fig_b():
    """EXPLORATORIA. Frecuencias de orig_bytes (N = 4, 8 ejecuciones juntas, sin muestrear) por clase."""
    from src.validation.analisis_loo import DEFINITIVAS, cargar_datos  # import tardio: arrastra el analisis

    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        datos = cargar_datos(DEFINITIVAS, [4])
    assert "cache incompleta" not in salida.getvalue(), "se habria regenerado el truncado: se para"
    todo = pd.concat([datos[(e, 4)] for e in DEFINITIVAS])
    todo["orig_bytes"] = pd.to_numeric(todo["orig_bytes"], errors="coerce").fillna(0).astype(int)
    f = todo.groupby(["clase", "orig_bytes"]).size().rename("n_conexiones").reset_index()
    f["proporcion_clase"] = f.n_conexiones / f.groupby("clase").n_conexiones.transform("sum")
    f.to_csv(DATOS_B, index=False, lineterminator="\n")
    tot = f.groupby("clase").n_conexiones.sum().to_dict()
    assert tot == {"ataque": 408813, "legitimo": 18886}, tot  # = exploratorio_resultados.txt
    umbral = pd.read_csv(f"{R}/exploratorio/arboles_comportamiento_n4.csv").umbral.mode()[0]

    lo, hi = 70, 145
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    for clase, etq, fc, ht in (("legitimo", "Legítimo", "white", "xx"), ("ataque", "Ataque", "0.65", "")):
        g = f[(f.clase == clase) & f.orig_bytes.between(lo, hi)]
        ax.bar(g.orig_bytes, 100 * g.proporcion_clase, width=0.85, color=fc, edgecolor="black", hatch=ht, lw=0.8,
               label=f"{etq} ({tot[clase]:,} flujos)".replace(",", "."))
    ax.axvline(umbral, color="black", ls="--", lw=1)
    ax.text(umbral - 1, ax.get_ylim()[1] * 0.97, f"umbral del J48 ({umbral:g})", fontsize=9, va="top", ha="right")
    fuera = f[~f.orig_bytes.between(lo, hi)]
    if len(fuera):
        nota = "; ".join(f"{r.n_conexiones} conexiones de {r.clase} con orig_bytes = {r.orig_bytes}" for r in fuera.itertuples())
        fig.text(0.01, 0.01, f"Fuera del eje: {nota}.", fontsize=8)
    ax.set_xlim(lo, hi)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: c(v, 0)))
    ax.set_xlabel("orig_bytes del flujo truncado a N = 4 (bytes)")
    ax.set_ylabel("Porcentaje de flujos de la clase")
    ax.legend(loc="center")
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    guardar(fig, "fig_orig_bytes_n4_EXPLORATORIA")


def guardar(fig, nombre):
    # sin fecha ni version en los metadatos: la misma entrada da los mismos bytes (SHA-256 reproducible)
    fig.savefig(f"{FIG}/{nombre}.png", dpi=300, metadata={"Software": None})
    fig.savefig(f"{FIG}/{nombre}.pdf", metadata={"CreationDate": None, "Creator": None, "Producer": None})
    plt.close(fig)


def tablas(d):
    p = principal(d)
    ns = d["nstar"]
    nombre = {"a_union_t7": "(a) principal: unión + IC t(7)", "b_union_bf": "(b) unión + IC corregido (Nadeau y Bengio)",
              "c_por_ejecucion_t7": "(c) muestreo por ejecución + IC t(7)"}
    t = pd.DataFrame([{"Variante": nombre[v], "N*": int(g.nstar.iloc[0]),
                       "Límite superior IC95 del contexto": c(g[g.N == str(g.nstar.iloc[0])].ic95_sup_contexto.iloc[0])}
                      for v, g in ns.groupby("variante")])
    escribir_tabla("tabla_nstar_variantes", t)

    t = pd.DataFrame([{"N": ETIQUETA_N[n], "Comportamiento: media [IC95]": ic(*p.loc[("comportamiento", n)][["media", "ic95_inf", "ic95_sup"]]),
                       "Contexto: media [IC95]": ic(*p.loc[("contexto", n)][["media", "ic95_inf", "ic95_sup"]])} for n in NS])
    escribir_tabla("tabla_mcc_por_n", t)

    j = d["j48"].set_index(["conjunto", "N", "pliegue"]).MCC
    x = d["ctx3"].set_index("ejecucion_test")
    filas = []
    for k in range(1, 9):
        e = f"def_{k}"
        ctx = j[("contexto", "3", k)]
        assert abs(ctx - x.loc[e, "MCC"]) < 1e-12, "contexto N=3 no coincide con el exploratorio"
        filas.append({"Pliegue": k, "Ejecución": e, "Nodo atacante": x.loc[e, "nodo_atacante"], "Semilla": x.loc[e, "semilla"],
                      "MCC comportamiento N = 3": c(j[("comportamiento", "3", k)]),
                      "MCC comportamiento N = 4": c(j[("comportamiento", "4", k)]), "MCC contexto N = 3": c(ctx)})
    m = lambda conj, n: c(sum(j[(conj, n, k)] for k in range(1, 9)) / 8)
    filas.append({"Pliegue": "Media", "Ejecución": "", "Nodo atacante": "", "Semilla": "",
                  "MCC comportamiento N = 3": m("comportamiento", "3"), "MCC comportamiento N = 4": m("comportamiento", "4"),
                  "MCC contexto N = 3": m("contexto", "3")})
    escribir_tabla("tabla_pliegues", pd.DataFrame(filas))

    rf = d["rf"].set_index(["conjunto", "pliegue"])
    filas = [{"Pliegue": k, "Ejecución": f"def_{k}", "MCC comportamiento": c(rf.loc[("comportamiento", k)].MCC),
              "MCC contexto": c(rf.loc[("contexto", k)].MCC)} for k in range(1, 9)]
    filas.append({"Pliegue": "Media", "Ejecución": "",
                  "MCC comportamiento": c(rf.loc["comportamiento"].MCC.mean()), "MCC contexto": c(rf.loc["contexto"].MCC.mean())})
    escribir_tabla("tabla_rf", pd.DataFrame(filas))

    tm = d["tam"]
    # el tamaño no depende de N ni del conjunto (comprobado): una fila por pliegue
    assert (tm.groupby(["muestreo", "pliegue"])[["n_train", "n_test"]].nunique() == 1).all().all()
    u = tm[tm.muestreo == "union"].groupby("pliegue")[["n_train", "n_test"]].first()
    e = tm[tm.muestreo == "por_ejecucion"].groupby("pliegue")[["n_train", "n_test"]].first()
    t = pd.DataFrame({"Pliegue": u.index, "Ejecución de prueba": [f"def_{k}" for k in u.index],
                      "Unión: entrenamiento": u.n_train.values, "Unión: prueba": u.n_test.values,
                      "Por ejecución: entrenamiento": e.n_train.values, "Por ejecución: prueba": e.n_test.values})
    escribir_tabla("tabla_tamanos", t)


if __name__ == "__main__":
    os.makedirs(FIG, exist_ok=True)
    os.makedirs(TAB, exist_ok=True)
    d = leer()
    comprobar(d)
    fig_a(d)
    fig_dos_paneles(d)
    tablas(d)
    fig_b()
    print("hecho")
