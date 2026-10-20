import numpy as np
import pandas as pd

pd.set_option("display.max_columns", None)
pd.set_option("display.width", 200)

train = pd.read_csv("data/UNSW_NB15_training-set.csv")
test = pd.read_csv("data/UNSW_NB15_testing-set.csv")

print("TRAIN:", train.shape)
print("TEST :", test.shape)
print()
print(list(train.columns))

print()
print("Mismas columnas y mismo orden en train/test:", list(train.columns) == list(test.columns))

# ---------- Paso 1: distribucion de clases ----------
print()
print("=== Paso 1: distribucion de attack_cat ===")
train_counts = train["attack_cat"].value_counts()
test_counts = test["attack_cat"].value_counts()
dist = pd.DataFrame({
    "train_n": train_counts,
    "train_%": (train_counts / len(train) * 100).round(2),
    "test_n": test_counts,
    "test_%": (test_counts / len(test) * 100).round(2),
})
print(dist)

# ---------- Paso 2: tipos, nulos y rangos ----------
print()
print("=== Paso 2: dtype, nulos y valores unicos (train) ===")
resumen = pd.DataFrame({
    "dtype": train.dtypes,
    "n_nulos": train.isna().sum(),
    "n_unicos": train.nunique(),
})
print(resumen)

numeric_cols = train.select_dtypes(include="number").columns

print()
print("=== Estadisticas de columnas numericas (train) ===")
stats = pd.DataFrame({
    "min": train[numeric_cols].min(),
    "max": train[numeric_cols].max(),
    "media": train[numeric_cols].mean(),
    "std": train[numeric_cols].std(),
    "n_unicos": train[numeric_cols].nunique(),
    "n_negativos": (train[numeric_cols] < 0).sum(),
})
print(stats)

constantes = [c for c in numeric_cols if train[c].nunique() == 1]
print()
print("Columnas numericas constantes (un solo valor):", constantes)

n_infinitos = int(np.isinf(train[numeric_cols]).sum().sum())
print("Valores infinitos en columnas numericas:", n_infinitos)

print()
print("=== Celdas vacias o solo espacios en columnas object ===")
object_cols = [c for c in train.columns if c not in numeric_cols]
for col in object_cols:
    train_blank = train[col].astype(str).str.strip().eq("").sum()
    test_blank = test[col].astype(str).str.strip().eq("").sum()
    print(f"{col}: train={train_blank}, test={test_blank}")

# ---------- Paso 3: categoricas ----------
print()
print("=== Paso 3: categoricas (proto, service, state) ===")
for col in ["proto", "service", "state"]:
    print(f"--- {col} ---")
    print(f"valores distintos: train={train[col].nunique()}, test={test[col].nunique()}")
    top10 = train[col].value_counts().head(10)
    top10_pct = (top10 / len(train) * 100).round(2)
    print(pd.DataFrame({"n": top10, "%": top10_pct}))
    print()

# ---------- Paso 4: cobertura train/test ----------
print("=== Paso 4: cobertura train/test (proto, service, state) ===")
for col in ["proto", "service", "state"]:
    train_vals = set(train[col].unique())
    test_vals = set(test[col].unique())

    solo_train = train_vals - test_vals
    solo_test = test_vals - train_vals

    print(f"--- {col} ---")
    print("Solo en train (no en test):", sorted(solo_train))
    print("Solo en test (no en train):", sorted(solo_test))

    if solo_test:
        mask = test[col].isin(solo_test)
        n_filas = int(mask.sum())
        pct = round(n_filas / len(test) * 100, 2)
        print(f"Filas de test afectadas: {n_filas} ({pct}%)")
    print()

# ---------- Paso 5: fuga de informacion ----------
print("=== Paso 5: fuga de informacion ===")

print("--- attack_cat vs label (train) ---")
print(pd.crosstab(train["attack_cat"], train["label"]))

print()
print("--- id por attack_cat (train) ---")
print(train.groupby("attack_cat")["id"].agg(["min", "max", "count"]))

print()
print(f"Rango id train: {train['id'].min()} - {train['id'].max()}")
print(f"Rango id test : {test['id'].min()} - {test['id'].max()}")

print()
cols_sin_id = [c for c in train.columns if c != "id"]
dup_train = int(train.duplicated(subset=cols_sin_id).sum())
dup_test = int(test.duplicated(subset=cols_sin_id).sum())
print(f"Filas duplicadas en train (sin id): {dup_train}")
print(f"Filas duplicadas en test (sin id): {dup_test}")

train_rows = set(map(tuple, train[cols_sin_id].to_numpy()))
n_overlap = sum(1 for row in map(tuple, test[cols_sin_id].to_numpy()) if row in train_rows)
print(f"Filas de test identicas a alguna fila de train (sin id): {n_overlap}")

# ---------- Paso 6: los otros ficheros ----------
print()
print("=== Paso 6: NUSW-NB15_features.csv ===")
features_doc = pd.read_csv("data/NUSW-NB15_features.csv", encoding="latin-1")
print(features_doc)

print()
print("=== Paso 6: primeras filas de UNSW-NB15_1.csv (sin cabecera) ===")
raw = pd.read_csv("data/UNSW-NB15_1.csv", header=None, low_memory=False, nrows=3)
print("Columnas detectadas:", raw.shape[1])
print(raw)

# ---------- Cierre paso 1: conflictos de etiqueta ----------
feature_cols = [c for c in train.columns if c not in ("id", "attack_cat", "label")]


def _resumen_grupo(s):
    vc = s.value_counts()
    return pd.Series({
        "n_filas": len(s),
        "n_clases": s.nunique(),
        "mayoritaria_n": vc.iloc[0],
        "combinacion": tuple(sorted(vc.index)),
    })


def analizar_conflictos(df, nombre):
    dup_mask = df.duplicated(subset=feature_cols, keep=False)
    dup_rows = df[dup_mask]
    n_filas_unicas = len(df) - len(dup_rows)

    print(f"--- {nombre} ---")

    if dup_rows.empty:
        techo = n_filas_unicas / len(df)
        print("Sin vectores de features duplicados.")
        print(f"Techo teorico de accuracy: {round(techo * 100, 2)}%")
        return

    grupos = dup_rows.groupby(feature_cols, sort=False)["attack_cat"].apply(_resumen_grupo).unstack()

    conflicto_mask = grupos["n_clases"] > 1
    n_grupos_conflicto = int(conflicto_mask.sum())
    filas_afectadas = int(grupos.loc[conflicto_mask, "n_filas"].sum())
    pct_afectadas = round(filas_afectadas / len(df) * 100, 2)

    print(f"Grupos de vectores identicos con mas de una clase: {n_grupos_conflicto}")
    print(f"Filas afectadas: {filas_afectadas} ({pct_afectadas}%)")

    techo = (grupos["mayoritaria_n"].sum() + n_filas_unicas) / len(df)
    print(f"Techo teorico de accuracy (prediciendo la clase mayoritaria por grupo): {round(techo * 100, 2)}%")

    top10 = (
        grupos.loc[conflicto_mask]
        .groupby("combinacion")["n_filas"]
        .sum()
        .sort_values(ascending=False)
        .head(10)
    )
    print("Top 10 combinaciones de clases en conflicto (por numero de filas):")
    for combinacion, n_filas in top10.items():
        print(f"  {combinacion}: {n_filas} filas")


print()
print("=== Cierre paso 1: conflictos de etiqueta (mismo vector de features, distinta clase) ===")
analizar_conflictos(train, "train")
print()
analizar_conflictos(test, "test")

# ---------- Cierre paso 1: cobertura acumulada de categoricas ----------
def cobertura(df, col):
    props = df[col].value_counts(normalize=True)
    cum = props.cumsum()

    print(f"--- {col} ---")
    for umbral in (0.90, 0.95, 0.99, 0.999):
        n = min(int((cum < umbral).sum()) + 1, len(cum))
        print(f"  {umbral * 100:.1f}%: {n} valores distintos")

    n99 = min(int((cum < 0.99).sum()) + 1, len(cum))
    print("  Valores hasta cubrir el 99% (individual):")
    for valor, pct in (props.iloc[:n99] * 100).items():
        print(f"    {valor}: {pct:.2f}%")


print()
print("=== Cierre paso 1: cobertura acumulada de proto/service/state (train) ===")
for col in ["proto", "service", "state"]:
    cobertura(train, col)
    print()
