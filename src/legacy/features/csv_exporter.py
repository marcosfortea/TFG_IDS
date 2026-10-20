import csv

from src.legacy.features.feature_extractor import FeatureExtractor

# Identificación: nunca entra al modelo, solo para etiquetar/depurar.
IDENTIFICATION_COLUMNS = [
    "flow_id", "src_ip", "src_port", "dst_ip", "dst_port",
    "proto_num", "start_time", "end_time",
]

# Etapa de observación. stage vale siempre "full" hasta la Fase 3
# (ventanas parciales n1, n2, n3...); el resto de columnas ya se calculan igual.
STAGE_COLUMNS = ["stage", "observed_pkts", "observed_bytes", "elapsed_time"]

# Nomenclatura UNSW-NB15 + etiquetas. Solo las columnas mapeadas en
# _IMPLEMENTED_FEATURES tienen valor; el resto se deja vacío hasta implementarse.
FEATURE_COLUMNS = [
    "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes", "rate",
    "sttl", "dttl", "sload", "dload", "sinpkt", "dinpkt", "sjit", "djit",
    "swin", "dwin", "stcpb", "dtcpb", "tcprtt", "synack", "ackdat", "smean", "dmean",
    "attack_cat", "label",
]

CSV_COLUMNS = IDENTIFICATION_COLUMNS + STAGE_COLUMNS + FEATURE_COLUMNS

PROTO_NUM = {"TCP": 6, "UDP": 17}

# columna CSV -> clave devuelta por FeatureExtractor.extract()
_IMPLEMENTED_FEATURES = {
    "dur": "duration",
    "proto": "proto",
    "spkts": "spkts",
    "dpkts": "dpkts",
    "sbytes": "sbytes",
    "dbytes": "dbytes",
    "rate": "rate",
    "sttl": "sttl",
    "dttl": "dttl",
    "sload": "sload",
    "dload": "dload",
    "smean": "smean",
    "dmean": "dmean",
}


def export_flows_to_csv(flows, output_path):
    """Escribe un CSV con una fila por flujo cerrado, en el esquema de tres bloques."""
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()

        for flow_id, flow in enumerate(flows, start=1):
            computed = FeatureExtractor.extract(flow)

            row = {col: "" for col in CSV_COLUMNS}
            row.update({
                "flow_id": flow_id,
                "src_ip": flow.src_ip,
                "src_port": flow.src_port,
                "dst_ip": flow.dst_ip,
                "dst_port": flow.dst_port,
                "proto_num": PROTO_NUM.get(flow.protocol, ""),
                "start_time": flow.start_time,
                "end_time": flow.end_time,
                "stage": "full",
                "observed_pkts": flow.packet_count,
                "observed_bytes": flow.total_bytes,
                "elapsed_time": flow.duration(),
            })
            for csv_col, extractor_key in _IMPLEMENTED_FEATURES.items():
                row[csv_col] = computed[extractor_key]

            writer.writerow(row)
