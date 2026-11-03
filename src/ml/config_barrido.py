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

# ---------------------------------------------------------------------------
# PRERREGISTRO (tutor, 03/11), fijado antes de ejecutar ningun modelo del
# apartado 1. Motivos en docs/bitacora.md.
# ---------------------------------------------------------------------------
METRICA_PRINCIPAL = "mcc_ddos"     # si no esta definido (p. ej., ZeroR), vale 0
TAU = 0.90                         # limite inferior del IC95 del MCC de comportamiento >= TAU
MCC_CONTEXTO_MAX = 0.10            # limite superior del IC95 del MCC de contexto < este valor
CONFIANZA_IC = 0.95
PLIEGUES = 10
RUNS = list(range(1, 11))          # validacion cruzada 10x10: 100 pliegues
# t de remuestreo corregida (Nadeau y Bengio 2003): var_corr = s2 * (1/J + n2/n1)
FACTOR_NADEAU_BENGIO = 1 / 100 + 1 / 9
GRADOS_LIBERTAD_IC = 99
INDICE_CLASE_DDOS = 2              # DOMINIO_CLASE = ["BENIGN", "DDoS"], 1-based

# Conjuntos de atributos (filtro RemoveByName sobre los ARFF ya validados)
COMPORTAMIENTO = ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"]
CONTEXTO_8 = ["proto", "service", "conn_state", "duration"]
CONTEXTO_10 = [*CONTEXTO_8, "orig_ip_bytes", "resp_ip_bytes"]
CONJUNTOS = {
    "comportamiento": {"dir_arff": "data/weka_comportamiento", "atributos": COMPORTAMIENTO},
    "contexto_8": {"dir_arff": "data/weka_contexto_8", "atributos": CONTEXTO_8},
    "contexto_10": {"dir_arff": "data/weka_contexto_10", "atributos": CONTEXTO_10},
    "todo_8": {"dir_arff": "data/weka_sin_ipbytes", "atributos": [*CONTEXTO_8, *COMPORTAMIENTO]},
    "todo_10": {"dir_arff": "data/weka", "atributos": [*CONTEXTO_10, *COMPORTAMIENTO]},
}
# Criterio de N*: menor N de REJILLA_N tal que, para ese N y todos los mayores
# de REJILLA_N ("full" se informa, pero no entra en el criterio):
#   (1) lim. inf. IC95 del MCC de CONJUNTO_COMPORTAMIENTO >= TAU, y
#   (2) lim. sup. IC95 del MCC de CONJUNTO_CONTEXTO_N < MCC_CONTEXTO_MAX.
CONJUNTO_COMPORTAMIENTO = "comportamiento"
CONJUNTO_CONTEXTO_N = "contexto_8"            # contexto_10 se informa como secundario
CONJUNTO_CONTEXTO_SECUNDARIO = "contexto_10"
