import os
import tempfile

import pandas as pd

from src.legacy.flow.flow_manager import FlowManager
from src.legacy.features.csv_exporter import export_flows_to_csv, CSV_COLUMNS


manager = FlowManager()

manager.process_packet("192.168.1.10", "8.8.8.8", 50000, 443, "TCP", 100)
manager.process_packet("8.8.8.8", "192.168.1.10", 443, 50000, "TCP", 200)
manager.process_packet("192.168.1.11", "1.1.1.1", 5000, 53, "UDP", 60)

flows = list(manager.flows.values())

fd, path = tempfile.mkstemp(suffix=".csv")
os.close(fd)
try:
    export_flows_to_csv(flows, path)

    df = pd.read_csv(path)

    assert list(df.columns) == CSV_COLUMNS
    assert len(df) == len(flows)
    assert (df["stage"] == "full").all()
    assert df.loc[0, "proto_num"] == 6  # TCP
    assert df.loc[0, "dur"] >= 0
    assert pd.isna(df.loc[0, "attack_cat"])  # feature no implementada -> vacía

    print(f"OK: {len(df)} filas exportadas, columnas correctas.")
finally:
    os.remove(path)
