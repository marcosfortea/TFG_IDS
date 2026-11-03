"""Parametros del barrido del DDoS. Solo constantes: cada decision (D1-D6)
cambia el comportamiento solo a traves de su constante. Motivos en
docs/bitacora.md."""

PCAPS = ["ddos_ventana", "benigno_1130_1330"]   # orden fijo de concatenacion
REJILLA_N = list(range(1, 16))                   # mas "full"
SEMILLAS = list(range(1, 11))                    # D4
POLITICA_AUSENTES = "abortar"                    # D1: "abortar" | "none"
KERBEROS_FRAGMENTADAS = "excluir"                # D2: "excluir" | "tolerancia"
NO_TCP_UDP = "excluir"                           # D3: "excluir" | "mantener"
HERRAMIENTA_BARRIDO = "script"                   # D5
CRITERIO_PRINCIPAL = "media"                     # D6: "media" | "por_semilla"
UMBRALES_P = [0.90, 0.95, 0.99]
UMBRAL_PRINCIPAL = 0.95
F1_MINIMO_REFERENCIA = 0.90
CLASIFICADORES = {
    "j48": "weka.classifiers.trees.J48",
    "rf": "weka.classifiers.trees.RandomForest",
    "part": "weka.classifiers.rules.PART",
}
CLASIFICADOR_BARRIDO = "j48"                     # los otros dos solo tras confirmacion
# Clasificadores de referencia (paso 3b): mismo protocolo, sin N*. ZeroR solo en full.
REFERENCIAS = {
    "zeror": "weka.classifiers.rules.ZeroR",
    "oner": "weka.classifiers.rules.OneR",
}

# Conjunto de caracteristicas (cambio de diseno del 27/10): la variante
# principal quita orig_ip_bytes y resp_ip_bytes (8 caracteristicas + clase).
# La de 10 caracteristicas se conserva como analisis exploratorio.
CARACTERISTICAS_EXCLUIDAS = ["orig_ip_bytes", "resp_ip_bytes"]
VARIANTES = {
    "sin_ipbytes": {
        "dir_arff": "data/weka_sin_ipbytes",
        "dir_resultados": "results/barrido_sin_ipbytes",
        "excluidas": CARACTERISTICAS_EXCLUIDAS,
    },
    "exploratoria_10car": {
        "dir_arff": "data/weka",
        "dir_resultados": "results/barrido",
        "excluidas": [],
    },
}
VARIANTE_PRINCIPAL = "sin_ipbytes"
