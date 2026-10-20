"""Test manual: requiere permisos de administrador/root y tráfico de red real.
Ejecutar: python -m src.legacy.capture.test_capture_export_live

Solo se ejecuta al lanzarlo directamente (no al importarlo, p. ej. en una
recogida automática de tests), y escribe el CSV en un fichero temporal fuera
del repositorio.
"""
import os
import tempfile

import pandas as pd

from src.legacy.capture.capturer import capture_and_export

DURATION_SECONDS = 30


def main():
    fd, output_path = tempfile.mkstemp(suffix=".csv")
    os.close(fd)
    try:
        flows = capture_and_export(DURATION_SECONDS, output_path)

        df = pd.read_csv(output_path)

        assert len(df) == len(flows), (
            f"Filas del CSV ({len(df)}) no coincide con flujos cerrados ({len(flows)})"
        )

        print(f"OK: {len(df)} filas cargadas con pandas, coincide con {len(flows)} flujos cerrados.")
    finally:
        os.remove(output_path)


if __name__ == "__main__":
    main()
