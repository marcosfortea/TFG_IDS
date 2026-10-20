import os

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder

COLUMNAS_A_ELIMINAR = ["id", "label"]
COLUMNA_OBJETIVO = "attack_cat"
COLUMNAS_CATEGORICAS = ["proto", "service", "state"]


def cargar_split(ruta):
    return pd.read_csv(ruta)


def separar_X_y(df):
    if COLUMNA_OBJETIVO not in df.columns:
        raise ValueError(f"Falta la columna objetivo '{COLUMNA_OBJETIVO}' en el DataFrame")

    y = df[COLUMNA_OBJETIVO]
    X = df.drop(columns=COLUMNAS_A_ELIMINAR + [COLUMNA_OBJETIVO])
    return X, y


def construir_preprocesador():
    """ColumnTransformer sin ajustar. Las numéricas van por remainder="passthrough";
    para añadir un StandardScaler más adelante basta con sustituir ese
    "passthrough" por un Pipeline/StandardScaler sobre las columnas numéricas."""
    return ColumnTransformer(
        transformers=[
            (
                "categoricas",
                OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=0.001, sparse_output=False),
                COLUMNAS_CATEGORICAS,
            ),
        ],
        remainder="passthrough",
    )


def ajustar_y_guardar(X_train, ruta_salida):
    preprocesador = construir_preprocesador()
    preprocesador.fit(X_train)
    joblib.dump(preprocesador, ruta_salida)
    return preprocesador


def cargar_y_aplicar(ruta_preprocesador, X):
    preprocesador = joblib.load(ruta_preprocesador)
    return preprocesador.transform(X)


if __name__ == "__main__":
    train = cargar_split("data/UNSW_NB15_training-set.csv")
    test = cargar_split("data/UNSW_NB15_testing-set.csv")

    X_train, y_train = separar_X_y(train)
    X_test, y_test = separar_X_y(test)

    os.makedirs("models", exist_ok=True)
    ruta_preprocesador = "models/preprocesador.joblib"

    preprocesador = ajustar_y_guardar(X_train, ruta_preprocesador)

    X_train_t = cargar_y_aplicar(ruta_preprocesador, X_train)
    X_test_t = cargar_y_aplicar(ruta_preprocesador, X_test)

    print("X_train transformado:", X_train_t.shape)
    print("X_test transformado :", X_test_t.shape)

    nombres = preprocesador.get_feature_names_out()
    print("Columnas totales generadas:", len(nombres))

    for col in COLUMNAS_CATEGORICAS:
        n = sum(1 for nombre in nombres if nombre.startswith(f"categoricas__{col}_"))
        print(f"  {col}: {n} columnas")
