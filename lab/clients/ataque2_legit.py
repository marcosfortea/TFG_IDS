# Legitimo de la prueba B: Chromium headless recorriendo las 7 rutas. Un contexto nuevo por visita.
import sys, time
from playwright.sync_api import sync_playwright
base, rondas = sys.argv[1], int(sys.argv[2])
rutas = ["/", "/productos.html", "/contacto.html", "/documentos.html", "/datos.json", "/style.css", "/app.js"]
with sync_playwright() as p:
    b = p.chromium.launch()
    for _ in range(rondas):
        for r in rutas:
            ctx = b.new_context(locale="es-ES")
            ctx.new_page().goto(base + r)
            ctx.close()
            time.sleep(0.1)
    b.close()
