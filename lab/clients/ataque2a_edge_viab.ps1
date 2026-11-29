# Viabilidad 2a (DESECHABLE, no se analiza como resultado): Edge headless contra las 7 rutas del servidor.
# Uso en W1 y luego en W2:  powershell -ExecutionPolicy Bypass -File .\ataque2a_edge_viab.ps1
#   -Segundos 120   duracion del bucle (por defecto 2 min)
#   -FreshProfile   perfil nuevo en cada lanzamiento (sin cache entre visitas)
param([int]$Segundos = 120, [switch]$FreshProfile, [string]$Base = "http://10.0.100.10")

$edge = (Get-Command msedge -ErrorAction SilentlyContinue).Source
if (-not $edge) {
    $edge = @("C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              "C:\Program Files\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $edge) { Write-Host "NO EXISTE msedge.exe: se descarta 2a"; exit 1 }
Write-Host "Ruta:    $edge"
Write-Host "Version: $((Get-Item $edge).VersionInfo.ProductVersion)"

$rutas = @("/", "/productos.html", "/contacto.html", "/documentos.html", "/datos.json", "/style.css", "/app.js")
$perfil = "C:\Temp\edge_tfg"
$salida = "C:\Temp\edge_tfg_dom.txt"
New-Item -ItemType Directory -Force C:\Temp | Out-Null
$fin = (Get-Date).AddSeconds($Segundos)
$i = 0; $ok = 0; $colgado = 0; $vacio = 0
$t0 = Get-Date
Write-Host "Inicio del bucle (hora de esta Windows): $($t0.ToString('HH:mm:ss'))"
while ((Get-Date) -lt $fin) {
    $ruta = $rutas[$i % $rutas.Count]; $i++
    if ($FreshProfile) { $perfil = "C:\Temp\edge_tfg_$i" }
    Remove-Item $salida -ErrorAction SilentlyContinue
    $args = @("--headless=new", "--disable-gpu", "--no-first-run", "--disable-sync", "--disable-background-networking",
              "--user-data-dir=$perfil", "--dump-dom", "$Base$ruta")
    $p = Start-Process -FilePath $edge -ArgumentList $args -PassThru -WindowStyle Hidden -RedirectStandardOutput $salida
    if (-not $p.WaitForExit(20000)) { $p.Kill(); $colgado++; continue }   # se cuelga: se mata y se cuenta
    if ((Test-Path $salida) -and (Get-Item $salida).Length -gt 0) { $ok++ } else { $vacio++ }
    if ($FreshProfile) { Remove-Item $perfil -Recurse -Force -ErrorAction SilentlyContinue }
}
$dur = ((Get-Date) - $t0).TotalSeconds
Write-Host ("Fin del bucle: {0}. Lanzamientos: {1} (con DOM: {2}, vacios: {3}, colgados: {4}) en {5:N0} s" -f (Get-Date).ToString('HH:mm:ss'), $i, $ok, $vacio, $colgado, $dur)
