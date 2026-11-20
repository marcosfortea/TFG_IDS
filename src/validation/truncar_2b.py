"""Prepara los conn.log truncados (N = 1..15) de una ejecucion de la serie 2b, con el mismo truncador y el mismo
Zeek por ocurrencia que en def_1..def_8 (piloto_contexto_n.truncar_y_unir). Si data/zeek/{e}_n{n}_conn.log ya existe,
no se repite. Solo prepara datos; no ejecuta ningun modelo.
Desde la raiz: python -m src.validation.truncar_2b 2b_1"""
import os
import sys
import time

from src.validation.piloto_contexto_n import truncar_y_unir

if __name__ == "__main__":
    e = sys.argv[1]
    for n in range(1, 16):
        if os.path.exists(f"data/zeek/{e}_n{n}_conn.log"):
            print(f"{e} N={n}: ya existe", flush=True)
            continue
        t0 = time.perf_counter()
        truncar_y_unir(e, n)
        print(f"{e} N={n}: listo en {time.perf_counter() - t0:.0f} s", flush=True)
