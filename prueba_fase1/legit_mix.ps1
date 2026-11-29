$base = "http://10.0.100.10"
$paths = @("/", "/productos.html", "/contacto.html", "/documentos.html", "/datos.json", "/style.css", "/app.js")
$deadline = (Get-Date).AddSeconds(720)
$contador = 0

while ((Get-Date) -lt $deadline) {
    $tipo = Get-Random -Minimum 1 -Maximum 101
    if ($tipo -le 70) {
        $p = $paths | Get-Random
        curl.exe -s -o NUL "$base$p"
        $contador++
    } elseif ($tipo -le 90) {
        $n = Get-Random -Minimum 2 -Maximum 5
        $urls = 1..$n | ForEach-Object { $base + ($paths | Get-Random) }
        curl.exe -s -o NUL $urls
        $contador++
    } else {
        $m = Get-Random -Minimum 3 -Maximum 9
        1..$m | ForEach-Object {
            $p = $paths | Get-Random
            Start-Process -FilePath "curl.exe" -ArgumentList "-s","-o","NUL","$base$p" -WindowStyle Hidden
        }
        $contador += $m
    }
    Start-Sleep -Milliseconds (Get-Random -Minimum 100 -Maximum 400)
}

Write-Host "fin. invocaciones aproximadas: $contador"
