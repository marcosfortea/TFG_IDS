# Material para el anexo de la memoria

Preparado el 23/11/2026 a partir del repositorio (rama `master`), de `docs/bitacora.md` y de `results/`. Cada cifra o línea cita su fuente. `<repo>` es la raíz del repositorio vista desde WSL (`/mnt/c/.../TFG`); `<pcap>`, `<arff>`, `<train.arff>` y `<test.arff>` son los ficheros de cada ejecución o pliegue.

## 1. Reproducción de la cadena

### 1.1 Versiones de las herramientas

Fuente: bitácora, «Versiones exactas del entorno (2026-10-20)».

| Herramienta | Versión | Dónde |
|---|---|---|
| Python | 3.14.4 | `.venv` del proyecto (Windows) |
| Scapy | 2.7.0 | `.venv`; fijada en `requirements.txt` |
| pandas | 3.0.5 (numpy 2.5.1) | `.venv`; fijada en `requirements.txt` |
| Java | OpenJDK 17.0.19 LTS (Amazon Corretto 17.0.19.10.1) | Windows |
| Weka | 3.8.6 | `C:\Program Files\Weka-3-8-6\weka.jar` |
| Zeek | 9.0.0 | `/opt/zeek/bin/zeek`, Ubuntu 22.04.1 LTS en WSL |
| tshark / capinfos | 3.6.2 (paquete 3.6.2-2) | Ubuntu 22.04.1 LTS en WSL |

### 1.2 Pasos

La columna «Fuente» dice de dónde sale la orden. «Registrada» quiere decir que la bitácora o un fichero de `results/` guardan la línea lanzada. «Del código» quiere decir que la línea se arma en el script indicado y la bitácora solo registra que ese paso se ejecutó.

**Fase 1 (CICIDS2017, viernes 07/07/2017: `ddos_ventana` y `benigno_1130_1330`)**

| Paso | Script | Orden | Fuente |
|---|---|---|---|
| Zeek sobre el pcap completo | — (a mano en WSL) | `zeek -C -r <repo>/data/pcaps/ddos_ventana.pcap` y `zeek -C -r <repo>/data/pcaps/benigno_1130_1330.pcap`; después se copia el `conn.log` a `data/zeek/<pcap>_conn.log` | Registrada (bitácora l.577–582) |
| Truncador, Zeek por ocurrencia y unión (rejilla N = 1..15) | `src/validation/generar_logs_rejilla.py` (truncador: `src/capture/pcap_truncator.py`, Scapy `RawPcapReader`/`RawPcapWriter`) | `src/validation/generar_logs_rejilla.py --borrar-occ 1 … 15` | Registrada (bitácora l.973) |
| — Zeek dentro del paso anterior, por fichero `occ` | `src/validation/validate_truncator.py` (`zeek_por_ficheros`) | `/opt/zeek/bin/zeek -C -r <repo>/data/truncados/<pcap>_n<N>_occ<k>.pcap`, con el bucle pasado por stdin a `wsl -d Ubuntu bash -s` | Del código (`validate_truncator.py:118-126`) |
| ARFF por N | `src/ml/prepare_weka.py` | `python -m src.ml.prepare_weka <n\|full>` | Registrada como forma de uso (bitácora l.933); no hay registro de cada lanzamiento |
| Weka J48, barrido 10×10 | `src/ml/barrido_weka.py` | Lanzador: `python -m src.ml.barrido_weka j48` (commit `125da8a`) y `python -m src.ml.barrido_weka j48 --variante sin_ipbytes` (commit `5c40911`). Línea de Weka por ARFF y semilla: `java -Duser.language=en -Duser.country=US -Xmx4g -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.classifiers.trees.J48 -t data/weka_sin_ipbytes/ddos_full.arff -x 10 -s 1 -v` | Registrada (bitácora l.1119 y l.1208; la línea de Weka, en `results/barrido*/ddos_*_j48_s*.json`) |
| Weka Experimenter, apartado 1 (fuente de la tabla del punto 5) | `src/apartado1/modelos_por_n.py` | `java --add-opens java.base/java.lang=ALL-UNNAMED -Duser.language=en -Duser.country=US -Xmx4g -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.experiment.Experiment -r -T <arff> -L 1 -U 10 -D "weka.experiment.CSVResultListener -O <salida.csv>" -P weka.experiment.CrossValidationResultProducer -- -X 10 -W weka.experiment.ClassifierSplitEvaluator -- -C 2 -W <clase>`, con `<clase>` = `weka.classifiers.trees.J48`, `weka.classifiers.rules.ZeroR` o `weka.classifiers.trees.DecisionStump` | Del código (`modelos_por_n.py:55-63`; constantes en `src/ml/config_barrido.py`) |

Opciones efectivas de J48 sin pasarle opciones: `weka.classifiers.trees.J48 -C 0.25 -M 2`, obtenidas con `weka.core.Utils.toCommandLine` (bitácora l.1086–1089). Weka por línea de órdenes no imprime las opciones si no se le pasan.

**Fase 2 (laboratorio GNS3: def_1–def_8 y 2b_1–2b_4)**

| Paso | Script | Orden | Fuente |
|---|---|---|---|
| Zeek sobre el pcap completo | — (WSL) | `/opt/zeek/bin/zeek -C -r <pcap>`, con los logs en `prueba_fase1/zeek_def_<k>/` y `prueba_fase1/zeek_2b_<k>/` | Herramienta y opciones registradas (bitácora l.1584 y l.2078); la línea completa no está registrada |
| Truncador, Zeek por ocurrencia y unión | `src/validation/piloto_contexto_n.py` (`truncar_y_unir`: `truncate_pcap`, `zeek_por_ficheros` y `unir_conn_logs`) | def_1–def_8: dentro de `analisis_loo` (siguiente fila). 2b: `python -m src.validation.truncar_2b 2b_<k>` | Del código (docstrings de `analisis_loo.py` y `truncar_2b.py`); salida de 2b en `results/ataque2b/logs/truncar_2b_<k>.txt` |
| Análisis LOO (8 pliegues), J48 y RF en N\* | `src/validation/analisis_loo.py` | `python -m src.validation.analisis_loo definitivas` | Del código (docstring); resultados congelados en la bitácora l.1712–1737 |
| — Weka J48 dentro de cada pliegue | `piloto_contexto_n.py` (`ejecutar_clasificador`) | `java -Duser.language=en -Duser.country=US -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.classifiers.trees.J48 -t <train.arff> -T <test.arff>` | Del código (`piloto_contexto_n.py:141-143`; clasificador en `analisis_loo.py:52`) |
| — Weka Random Forest (solo en N\*) | ídem | `java -Duser.language=en -Duser.country=US -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.classifiers.trees.RandomForest -S 42 -t <train.arff> -T <test.arff>` | Del código (`analisis_loo.py:53`); prerregistrado en la bitácora l.1706 |
| Serie 2b (modelo ya entrenado y LOO de 4 pliegues) | `src/validation/analisis_2b.py` | `python -m src.validation.analisis_2b modelo` y `python -m src.validation.analisis_2b loo` | Del código (docstring); salida de `loo` en `results/ataque2b/logs/loo_2b.txt` |
| Tasa de SYN | `src/validation/tasa_syn.py` | `python -m src.validation.tasa_syn`. Dentro: `tshark -r <repo>/<pcap> -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==10.0.100.10" -T fields -e frame.time_epoch` y `TZ=UTC capinfos -a -e -T -m <repo>/<pcap>` | Del código (docstring y `tasa_syn.py:42-46`); salida en `results/ataque2b/logs/tasa_syn.txt` |

Opciones efectivas de Random Forest: Weka no las imprime (bitácora l.1086). Los valores por defecto de Weka 3.8.6 son `-P 100 -I 100 -num-slots 1 -K 0 -M 1.0 -V 0.001 -S 1` (bitácora l.1090). Con `-S 42`, la línea equivalente sería `-P 100 -I 100 -num-slots 1 -K 0 -M 1.0 -V 0.001 -S 42`. Esto último es una deducción y no se ha verificado en la salida.

## 2. Reglas de etiquetado

### 2.1 CICIDS2017 (`src/labeling/label_conn.py`, `label_ddos`; exclusiones adicionales en `src/ml/exclusiones.py`)

Constantes: atacante `172.16.0.1`; víctima `192.168.10.50`, TCP, puerto 80. Franja del ataque: `ts` entre 1499453760 y 1499454960, con los dos extremos incluidos (18:56:00–19:16:00 UTC, 15:56–16:16 en hora local UTC−3). Margen `contiguo`: 1.800 s. Red del atacante: `205.174.165.0/24`. Víctimas del Bot: `192.168.10.5`, `.8`, `.9`, `.14` y `.15`.

Las reglas se aplican en este orden y decide la primera que se cumple:

| Orden | Condición | Etiqueta / motivo | Conexiones (`ddos_ventana` + `benigno_1130_1330`) |
|---|---|---|---|
| 1 | Algún extremo en `205.174.165.0/24` | EXCLUIDO / `red_atacante` | 390 + 1.506 = 1.896 |
| 2 | ICMP de `172.16.0.1` a una víctima del Bot | EXCLUIDO / `bot_icmp` | 25 + 0 |
| 3 | Patrón (`172.16.0.1` → `192.168.10.50`, TCP/80), en la franja y `orig_bytes` > 0 | DDoS | 94.614 + 0 |
| 4 | Patrón en la franja con `orig_bytes` = 0 o vacío | EXCLUIDO / `sin_datos` | 0 + 0 |
| 5 | Patrón fuera de la franja y a menos de 1.800 s de un extremo (desigualdad estricta) | EXCLUIDO / `contiguo` | 1.069 + 0 |
| 6 | Resto | BENIGN | 22.239 + 37.524 |
| D2 | Conexión UDP de referencia cuya 5-tupla tiene datagramas IPv4 fragmentados (Kerberos, UDP/88) | excluida / `fragmentacion_ip` | 5 + 21 = 26 (todas BENIGN) |
| D3 | Conexión no TCP/UDP que no es EXCLUIDO (el truncador no la recorta) | excluida / `no_truncable` | 1 + 1 = 2 (todas BENIGN) |

Recuentos: bitácora l.470–473 (reglas 1–6) y l.906–908 (D2 y D3). Conjunto evaluado: 157.367 − 2.990 − 28 = **154.349** (94.614 DDoS y 59.735 BENIGN; bitácora l.921 y l.935).

### 2.2 Escenario de laboratorio (`src/labeling/label_fase2.py`, `label_fase2`)

Las IP se pasan por ejecución (`EJECUCIONES` en `src/validation/piloto_contexto_n.py`): W1 = `10.0.1.10` y W2 = `10.0.2.10`. La ventana real del ataque va del `ts` mínimo al máximo de las conexiones del atacante (`ventana_real`), así que no hay clase `contiguo`.

| Orden | Condición (sobre `id.orig_h`) | Clase | ¿Entra en el análisis? |
|---|---|---|---|
| a | IP del nodo legítimo | `legitimo` | Sí |
| b | IP del atacante y `orig_bytes` > 0 | `ataque` | Sí |
| c | IP del atacante y `orig_bytes` = 0 o vacío | `sin_datos` | No |
| d | Cualquier otro origen | `otro` | No |

Extracto de `src/labeling/label_fase2.py`, líneas 10–44 (35 líneas):

```python
CLASE_ATAQUE = "ataque"
CLASE_LEGITIMO = "legitimo"
CLASE_SIN_DATOS = "sin_datos"
CLASE_OTRO = "otro"


def label_fase2(df, atacante_ip, legitimo_ip):
    """Anade 'clase' (ataque / legitimo / sin_datos / otro).

    La ventana real [inicio_real, fin_real] es el ts minimo y maximo de las
    conexiones del propio atacante_ip (ya no se pasa por parametro). Reglas
    en orden; la primera que se cumple decide, por id.orig_h:
    a. legitimo_ip -> "legitimo" (siempre).
    b. atacante_ip, orig_bytes > 0 -> "ataque".
    c. atacante_ip, orig_bytes == 0 o vacio -> "sin_datos".
    d. cualquier otro id.orig_h -> "otro".

    Por construccion, toda conexion del atacante cae dentro de su propia
    ventana real: ya no existe la clase "excluido_contiguo"."""
    orig_bytes = pd.to_numeric(df["orig_bytes"], errors="coerce")

    es_legitimo = df["id.orig_h"] == legitimo_ip
    es_atacante = df["id.orig_h"] == atacante_ip
    con_datos = orig_bytes > 0  # NaN (campo vacio) no es > 0: cuenta como sin datos

    reglas = [
        (es_legitimo, CLASE_LEGITIMO),
        (es_atacante & con_datos, CLASE_ATAQUE),
        (es_atacante, CLASE_SIN_DATOS),
    ]
    condiciones = [c.to_numpy() for c, _ in reglas]

    etiquetado = df.copy()
    etiquetado["clase"] = np.select(condiciones, [e for _, e in reglas], CLASE_OTRO)
    return etiquetado
```

## 3. Scripts y ficheros del laboratorio

Contenido íntegro de los ficheros versionados. El número de líneas cuenta también la última si no termina en salto de línea, como pasa en `prep.sh`, `ini.sh` y `fin.sh`. No se incluyen `ataque2b_curl.ps1` ni nada de LOIC. Los `prep2.sh`, `ini2.sh` y `fin2.sh` de `lab/router/` y el Dockerfile de `lab/cliente_ataque2/` tampoco están, porque no se pidieron; el de `lab/cliente_ataque2/` además no está versionado.

### `lab/clients/legit_mix.ps1` (28 líneas, 996 B, SHA-256 `1b9787f27f9399c38812c0f0ce5f239ebe8f68ab9254b1e08a99937d79a16a86`)

```powershell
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
```

### `lab/router/netem_random.py` (12 líneas, 467 B, SHA-256 `d267d6355d93f58fdb6bd2bc21e7c622e6da6d1c054b72cdaa4603b072a2d964`)

```python
import random, subprocess, time, sys, datetime

seed = int(sys.argv[1]) if len(sys.argv) > 1 else 42
rng = random.Random(seed)
interfaces = ["eth0", "eth1"]

while True:
    for iface in interfaces:
        delay = rng.randint(10, 100)
        subprocess.run(["tc", "qdisc", "replace", "dev", iface, "root", "netem", "delay", f"{delay}ms"])
        print(f"{datetime.datetime.utcnow().isoformat()} {iface} delay={delay}ms seed={seed}", flush=True)
    time.sleep(15)
```

### `lab/router/prep.sh` (17 líneas, 736 B, SHA-256 `88b55bc4656b197bb2732882c0ffef2a35868f5448130468cbce8ac8064146fa`)

```sh
#!/bin/sh
D=/mnt/hgfs/compartida
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
docker cp $D/netem_random.py $R:/netem_random.py || { echo "ERROR: cp netem"; exit 1; }
docker cp $D/legit_mix.ps1 $R:/legit_mix.ps1 || { echo "ERROR: cp legit"; exit 1; }
docker exec $R ps | grep -q "http.server" || docker exec -d $R python3 -m http.server 8000
S=$(docker exec $R grep -c "time.sleep(15)" /netem_random.py)
L=$(docker exec $R head -n 1 /legit_mix.ps1)
echo "netem sleep(15): $S"
echo "legit linea 1: $L"
[ "$S" -ge 1 ] || { echo "ERROR: netem no es la version de 15 s"; exit 1; }
case "$L" in
  '$base'*) ;;
  *) echo "ERROR: legit_mix.ps1 incorrecto"; exit 1;;
esac
echo OK
```

### `lab/router/ini.sh` (29 líneas, 1277 B, SHA-256 `755e254c3a5d4e0b7d3ab7d0d1889678df19cb3988aaf755aab2c69621e450db`)

```sh
#!/bin/sh
N=$1
case $N in
  1|4|5|8) AT=W1; LE=W2;;
  2|3|6|7) AT=W2; LE=W1;;
  *) echo "ERROR: uso: sh ini.sh N (1-8)"; exit 1;;
esac
SEED=$((2000+N))
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
echo "def_$N: atacante $AT (LOIC), legitimo $LE (legit_mix.ps1), semilla $SEED"
docker exec $R pkill -9 -f netem_random.py
docker exec $R pkill -9 tcpdump
sleep 1
docker exec -d $R sh -c "python3 /netem_random.py $SEED > /netem_log.txt 2>&1"
T=$(date -u +%s)
docker exec -d $R timeout 720 tcpdump -i eth4 -w /captura_def_$N.pcap
sleep 3
docker exec $R ls -l /captura_def_$N.pcap || { echo "ERROR: no hay pcap"; exit 1; }
NN=$(docker exec $R ps | grep -cE "[0-9] python3 /netem_random.py")
NT=$(docker exec $R ps | grep -c "tcpdump -i eth4")
echo "procesos netem: $NN (debe ser 1); tcpdump: $NT (debe ser 2)"
[ "$NN" = "1" ] && [ "$NT" -ge 1 ] || { echo "ERROR: procesos incorrectos"; exit 1; }
echo "Hora UTC de la GNS3 VM (las Windows van con otro reloj):"
echo "  inicio captura: $(date -u -d @$T +%T)"
echo "  LOIC start:     $(date -u -d @$((T+120)) +%T)"
echo "  LOIC stop:      $(date -u -d @$((T+600)) +%T)"
echo "  fin captura:    $(date -u -d @$((T+720)) +%T)"
echo "AHORA: lanza legit_mix.ps1 en $LE. OK"
```

### `lab/router/fin.sh` (24 líneas, 1161 B, SHA-256 `91f41ec5d7c607ef06cc37070df8e0704958f5d86fc5d527a926dcc330c9af7b`)

```sh
#!/bin/sh
N=$1
case $N in
  1|4|5|8) A=10.0.1.10; L=10.0.2.10;;
  2|3|6|7) A=10.0.2.10; L=10.0.1.10;;
  *) echo "ERROR: uso: sh fin.sh N (1-8)"; exit 1;;
esac
D=/mnt/hgfs/compartida
F=/captura_def_$N.pcap
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
if docker exec $R ps | grep -q "tcpdump -i eth4"; then echo "ERROR: la captura sigue en marcha"; exit 1; fi
docker exec $R ls -l $F || { echo "ERROR: no hay pcap"; exit 1; }
docker cp $R:$F $D/captura_def_$N.pcap || { echo "ERROR: cp pcap"; exit 1; }
docker cp $R:/netem_log.txt $D/netem_log_def_$N.txt || { echo "ERROR: cp log"; exit 1; }
docker exec $R pkill -9 -f netem_random.py
ls -l $D/captura_def_$N.pcap $D/netem_log_def_$N.txt
echo "Primer paquete (UTC):"
docker exec $R tcpdump -nr $F -tttt -c 1 2>/dev/null | cut -c1-26
for IP in $A $L; do
  echo "SYN desde $IP (n, primero, ultimo):"
  docker exec $R tcpdump -nr $F -tttt "src host $IP and dst port 80 and tcp[tcpflags]==2" 2>/dev/null | awk 'NR==1{p=$2}{u=$2}END{print NR, p, u}'
done
echo "Atacante = $A. Su primer SYN debe caer ~2:00 tras el primer paquete y el ultimo ~10:00. OK"
```

### `lab/router/Dockerfile` (3 líneas, 161 B, SHA-256 `aab121024e8f2d3dfd57ddfe986138dcbac3ff8fd8fb2a3a701d3d6fa7732f41`)

```dockerfile
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache iproute2 tcpdump python3 samba-client
CMD ["sh"]
```

### `lab/nginx/Dockerfile` (2 líneas, 124 B, SHA-256 `b3ee3871d3eaf3253b9fd540f2857d16758792cc7f4f3d0067517ee44e98e7fe`)

```dockerfile
FROM nginx:alpine@sha256:785835ea65db4bba6f021acc0f3be91b0fef76a53fe41f8588c6698d2aed0606
COPY site/ /usr/share/nginx/html/
```

## 4. SHA-256 de las capturas de 2b y de viabilidad de 2a (Tabla 32)

Se han recalculado el 23/11 sobre los ficheros de `prueba_fase1/` y coinciden con los anotados en la bitácora (l.2104–2114) y en `prueba_fase1/ejecuciones_fase2.csv`.

| Fichero | SHA-256 |
|---|---|
| `captura_2b_1.pcap` | `ece184065fec49090c5920b9006054d09d9a6bc218fd36a0075b48ecf58f13a3` |
| `captura_2b_2.pcap` | `cdd8c1f37a1b592c759bc167a046e9e21eedb0e569b3b5fdf5e560c617391f83` |
| `captura_2b_3.pcap` | `50e7e960485f7821d2fc943f6cd73bad09d061d9babdb9ea8ef61e48d669cfff` |
| `captura_2b_4.pcap` | `2ab4c9e3455abcf51e45ac446f8e6c59bb8aac8d718c709f7426b5cabf09793c` |
| `netem_log_2b_1.txt` | `96b65624f7e7ead4b7a9529492a7619f6e1e6967f21ea6f3fd85bce80fe27d8b` |
| `netem_log_2b_2.txt` | `6a1f02eac7049b299818c28bb0c07ff61359473ebb142b722b4ea56d11cf8c21` |
| `netem_log_2b_3.txt` | `0bd0e53819cb2f3eab6ee213d30851497d4fbac39586e77ec53db808844b7303` |
| `netem_log_2b_4.txt` | `872b87df5cf90ef0fe3a453f9463906a30c0a7d7ea135cd33fc6646ed34caee7` |
| `viab_2a_edge_20-11.pcap` | `75c2026049ef2a2c9ffb150d485570be5a41c291af94f680aa5d9645e7042837` |

La captura de viabilidad de 2a no tiene registro de netem: no hay ningún `netem_log` asociado en `prueba_fase1/` y la bitácora no lo menciona (l.2099 y l.2296–2318). El intento descartado de 2b_1 (`captura_2b_1_descartada_a.pcap` y su netem) no se incluye porque no se analiza.

## 5. MCC medio de DDoS por N en CICIDS2017 (apartado 1)

Fuente: `results/apartado1/c_modelos_por_n.csv` (columna `mcc_media`), Experimenter de Weka con validación cruzada 10×10, igual que la bitácora l.1396–1413. Los conjuntos son `comportamiento`, `contexto_8` (principal), `contexto_10`, `todo_8` y `todo_10` con J48. Como referencias aparecen ZeroR y DecisionStump (sobre `todo_10`) y la regla `proto = tcp`. Si la Tabla 20 usa solo una parte de estas columnas, se toman esas.

| N | comportamiento | contexto_8 | contexto_10 | todo_8 | todo_10 | ZeroR | DecisionStump | `proto = tcp` |
|---|---|---|---|---|---|---|---|---|
| 1 | 0,0000 | 0,7607 | 0,8791 | 0,7652 | 0,8791 | 0,0000 | 0,8611 | 0,7592 |
| 2 | 0,7830 | 0,9984 | 1,0000 | 0,9997 | 1,0000 | 0,0000 | 0,8811 | 0,7592 |
| 3 | 0,7700 | 0,8948 | 0,9389 | 0,8951 | 0,9390 | 0,0000 | 0,8107 | 0,7592 |
| 4 | 0,9999 | 0,9727 | 0,9999 | 0,9999 | 0,9999 | 0,0000 | 0,9568 | 0,7592 |
| 5 | 1,0000 | 0,9817 | 0,9999 | 1,0000 | 1,0000 | 0,0000 | 0,9578 | 0,7592 |
| 6 | 1,0000 | 0,9424 | 0,9999 | 1,0000 | 1,0000 | 0,0000 | 0,9585 | 0,7592 |
| 7 | 1,0000 | 0,9449 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 0,9864 | 0,7592 |
| 8 | 1,0000 | 0,9587 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 0,9961 | 0,7592 |
| 9 | 0,9999 | 0,9764 | 0,9999 | 0,9999 | 0,9999 | 0,0000 | 0,9999 | 0,7592 |
| 10 | 0,9999 | 0,9975 | 0,9999 | 0,9999 | 0,9999 | 0,0000 | 0,9999 | 0,7592 |
| 11 | 0,9999 | 0,9994 | 1,0000 | 0,9999 | 0,9999 | 0,0000 | 0,9999 | 0,7592 |
| 12 | 0,9999 | 0,9996 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 0,9999 | 0,7592 |
| 13 | 0,9997 | 0,9996 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 0,9997 | 0,7592 |
| 14 | 1,0000 | 0,9997 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 0,9990 | 0,7592 |
| 15 | 1,0000 | 0,9997 | 1,0000 | 1,0000 | 1,0000 | 0,0000 | 0,9981 | 0,7592 |
| completo | 1,0000 | 0,9996 | 0,9999 | 1,0000 | 1,0000 | 0,0000 | 0,9956 | 0,7592 |

## 6. Contraste con las etiquetas de Liu et al. [8]

Fuente: `results/contraste_liu/tabla_etiquetas.csv` (commit `e418ffa`; prerregistro `8ede9a0`). Las columnas son la etiqueta de [8] del flujo principal de cada conexión. «Sin pareja (a)» quiere decir que la conexión cae dentro de un flujo de [8] que empezó antes. «Sin pareja (b)» quiere decir que no hay ningún flujo de [8] de su 5-tupla que la cubra.

| Nuestra etiqueta | BENIGN en [8] | DDoS en [8] | Sin pareja (a) | Sin pareja (b) | Total | Acuerdo |
|---|---|---|---|---|---|---|
| DDoS | 533 | 94.081 | 0 | 0 | 94.614 | 99,44 % |
| BENIGN | 58.103 | 0 | 1.473 | 159 | 59.735 | 100 % |
| **Total** | 58.636 | 94.081 | 1.473 | 159 | 154.349 | |

El acuerdo es acuerdo / (acuerdo + desacuerdo), sin contar las conexiones sin pareja (`acuerdo_por_clase.csv`: 99,4367 % y 100 %). Ningún flujo principal tiene la etiqueta «Botnet», «Botnet - Attempted» ni «Portscan».

## 7. Commits de prerregistro en `docs/anexo_commits_prerregistro.md`

`docs/anexo_commits_prerregistro.md` (redactado el 19/11) **no incluye** `7c2d353`, `cd6c2e6` ni `83776a7`. Lista 8 commits: `dc43a6d`, `6798f92`, `1daa7a5`, `fa76b6f`, `2b2017b`, `6c499ed`, `dc9cfe9` y `1d225bf`. Tampoco incluye `8ede9a0` (prerregistro del contraste con [8], 22/11). No se ha modificado.

| Commit | Fecha y hora | Mensaje |
|---|---|---|
| `cd6c2e6` | 2026-11-19 18:56:21 | Aclaracion del prerregistro 6c499ed (puntos 2 y 3) antes de la primera ejecucion del laboratorio |
| `83776a7` | 2026-11-19 18:59:27 | Bitacora: confirmadas por Direccion las dos precisiones del prerregistro de la tasa (umbral con 11 ejecuciones; ventana de 100 ms) |
| `7c2d353` | 2026-11-20 16:07:39 | Prerregistro: analisis descriptivo de la captura de viabilidad de 2a (Edge legitimo) con el modelo ya entrenado de (i) |
| `8ede9a0` | 2026-11-22 12:14:08 | Bitacora: prerregistro del contraste del etiquetado de CICIDS2017 con Liu et al. [8] |
