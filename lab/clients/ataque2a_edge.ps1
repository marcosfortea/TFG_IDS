# 2a LEGITIMO. El atacante de 2a es LOIC, manual.
# Corre en el nodo LEGITIMO de 2a, lanzado a la vez que empieza la captura (como legit_mix.ps1 en las definitivas).
# Edge headless contra las 7 rutas del servidor, rotando en orden, durante 720 s (12 min).
# Es la version de ejecucion de ataque2a_edge_viab.ps1 con la misma politica de cache: perfil NUEVO en cada
# lanzamiento (-FreshProfile en la viabilidad), asi que ningun lanzamiento reutiliza la cache del anterior.
# Uso: powershell -ExecutionPolicy Bypass -File .\ataque2a_edge.ps1
#   -Segundos 720   duracion del bucle (12 min)
param([int]$Segundos = 720, [string]$Base = "http://10.0.100.10")

$edge = (Get-Command msedge -ErrorAction SilentlyContinue).Source
if (-not $edge) {
    $edge = @("C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              "C:\Program Files\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $edge) { Write-Host "NO EXISTE msedge.exe"; exit 1 }
Write-Host "Edge: $edge  version $((Get-Item $edge).VersionInfo.ProductVersion)"

$rutas = @("/", "/productos.html", "/contacto.html", "/documentos.html", "/datos.json", "/style.css", "/app.js")
$salida = "C:\Temp\edge_tfg_dom.txt"
New-Item -ItemType Directory -Force C:\Temp | Out-Null
$t0 = Get-Date
$fin = $t0.AddSeconds($Segundos)
$proximo = $t0.AddSeconds(60)
$i = 0; $ok = 0; $vacio = 0; $matados = 0
Write-Host "Inicio (hora de esta Windows): $($t0.ToString('HH:mm:ss')); fin previsto: $($fin.ToString('HH:mm:ss'))"

while ((Get-Date) -lt $fin) {
    $ruta = $rutas[$i % $rutas.Count]; $i++
    $perfil = "C:\Temp\edge_tfg_$i"
    Remove-Item $salida -ErrorAction SilentlyContinue
    $argumentos = @("--headless=new", "--disable-gpu", "--no-first-run", "--disable-sync", "--disable-background-networking",
                    "--user-data-dir=$perfil", "--dump-dom", "$Base$ruta")
    $p = Start-Process -FilePath $edge -ArgumentList $argumentos -PassThru -WindowStyle Hidden -RedirectStandardOutput $salida
    if ($p.WaitForExit(20000)) {
        if ((Test-Path $salida) -and (Get-Item $salida).Length -gt 0) { $ok++ } else { $vacio++ }
    } else {
        taskkill /PID $p.Id /T /F | Out-Null   # se cuelga: se mata el arbol de procesos y se cuenta
        $matados++
    }
    Remove-Item $perfil -Recurse -Force -ErrorAction SilentlyContinue
    if ((Get-Date) -ge $proximo) {
        Write-Host ("  {0}: lanzamientos {1}, matados a 20 s {2}" -f (Get-Date).ToString('HH:mm:ss'), $i, $matados)
        $proximo = $proximo.AddSeconds(60)
    }
}
Get-ChildItem C:\Temp -Directory -Filter "edge_tfg_*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
$dur = ((Get-Date) - $t0).TotalSeconds
Write-Host ("Fin: {0}. Lanzamientos: {1} (con DOM: {2}, vacios: {3}, matados a 20 s: {4}) en {5:N0} s" -f (Get-Date).ToString('HH:mm:ss'), $i, $ok, $vacio, $matados, $dur)
