math.randomseed(os.time())
local paths = {"/", "/productos.html", "/contacto.html",
  "/documentos.html", "/datos.json", "/style.css", "/app.js"}
wrk.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
wrk.headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
wrk.headers["Accept-Language"] = "es-ES,es;q=0.9"
wrk.headers["Accept-Encoding"] = "gzip, deflate"
wrk.headers["Connection"] = "close"   -- comenta esta linea para la variante keep-alive
request = function()
  return wrk.format("GET", paths[math.random(#paths)])
end
