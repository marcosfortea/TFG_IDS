$base = "http://10.0.100.10"
$paths = @("/", "/productos.html", "/contacto.html", "/documentos.html", "/datos.json", "/style.css", "/app.js")
$deadline = (Get-Date).AddSeconds(720)
while ((Get-Date) -lt $deadline) {
    $p = $paths | Get-Random
    try {
        Invoke-WebRequest -Uri ($base + $p) -UseBasicParsing | Out-Null
    } catch {
    }
    Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 2000)
}
Write-Host "fin"
