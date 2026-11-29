# Determinación del número mínimo de paquetes necesarios para la detección temprana de ataques de red mediante aprendizaje automático

El trabajo estudia qué aprende realmente un detector que mira los primeros paquetes de una conexión. Para responderlo, mide con LOIC el número mínimo de paquetes (N\*) con el que el comportamiento de la conexión separa el ataque del tráfico legítimo, y qué información de esos paquetes lo permite. El código de este repositorio es el instrumento de esa medida.

Usa dos fuentes:

- **Estudio preliminar con CICIDS2017**: pcap del viernes 07/07/2017, recortado en la ventana del DDoS (`ddos_ventana`) y en un tramo benigno (`benigno_1130_1330`).
- **Escenario propio en GNS3**: router, servidor nginx y dos clientes (W1 y W2). Incluye las ejecuciones definitivas de LOIC (`def_1`–`def_8`), la inundación con curl (serie 2b, `2b_1`–`2b_4`) y el navegador Edge (serie 2a: solo prueba de viabilidad; evaluación descriptiva).

El registro de decisiones, validaciones y resultados está en [`docs/bitacora.md`](docs/bitacora.md). Las órdenes de cada paso, las reglas de etiquetado y los scripts del laboratorio están en [`docs/anexo_material.md`](docs/anexo_material.md). Los commits de prerregistro están en [`docs/anexo_commits_prerregistro.md`](docs/anexo_commits_prerregistro.md).

## Cadena de análisis

Es la misma para las dos fuentes:

```
captura completa ──Zeek -C──> conn.log de referencia
        │                              │
        └──> truncador (N primeros paquetes de cada conexión) ──> pcaps occ{k} ──Zeek -C──> conn.log por N
                                                                                                │
             emparejamiento con la referencia y etiquetado <────────────────────────────────────┘
                     │
                     └──> ARFF ──> Weka ──> MCC e IC95 por N
```

- **Truncador** (`src/capture/pcap_truncator.py`). Cada paquete TCP/UDP se asigna a la conexión más reciente de su 5-tupla en el conn.log de referencia, en orden de llegada. La k-ésima conexión de cada 5-tupla se escribe en un pcap propio (`occ{k}`) y los paquetes se copian byte a byte.
- **Emparejamiento** (`_emparejar` en `src/ml/prepare_weka.py`). Cada fila del conn.log truncado hereda la clase de su conexión en la referencia.
- **Etiquetado.** En CICIDS2017 lo hace `src/labeling/label_conn.py`; en el escenario, `src/labeling/label_fase2.py`, según el papel del nodo (atacante o legítimo).
- **MCC e IC95**, con el ataque como clase positiva. En CICIDS2017 se usa validación cruzada 10×10, con la t de remuestreo corregida de Nadeau y Bengio (`src/apartado1/metricas.py`). En el escenario se deja fuera una ejecución en cada pliegue y la t tiene pliegues − 1 grados de libertad (`src/validation/analisis_loo.py`). El criterio de N\* está en `src/ml/config_barrido.py`.

Las órdenes de Python se lanzan desde la raíz del repositorio.

### CICIDS2017

1. **Recorte** del pcap original con `editcap` (en WSL), por intervalo de tiempo UTC. Por ejemplo, la ventana del DDoS:
   ```
   TZ=UTC editcap -A "2017-07-07 18:50:00" -B "2017-07-07 19:25:00" Friday-WorkingHours.pcap ddos_ventana.pcap
   ```
2. **Zeek sobre el pcap completo** (en WSL). El `conn.log` que sale es la referencia: fija las fronteras de cada conexión y no se regenera.
   ```
   wsl -d Ubuntu bash -lc "cd <directorio de trabajo> && /opt/zeek/bin/zeek -C -r <ruta>/data/pcaps/ddos_ventana.pcap"
   ```
   Se copia como `data/zeek/<pcap>_conn.log`.
3. **Etiquetado** de las conexiones (DDoS / BENIGN / EXCLUIDO, con el motivo):
   ```
   python -m src.labeling.label_conn
   ```
4. **Truncado a N paquetes, Zeek por ocurrencia y validación del truncador:**
   ```
   python -m src.capture.pcap_truncator <pcap> <conn.log de referencia> <prefijo de salida> <N>
   python -m src.validation.validate_truncator
   ```
   Los conn.log truncados de la rejilla N = 1..15 se generan con:
   ```
   python -m src.validation.generar_logs_rejilla [--borrar-occ] [N ...]
   ```
5. **ARFF** para Weka. Primero se calculan las exclusiones adicionales (fragmentación IP y tráfico que no es TCP/UDP) y después se construye el ARFF de `full` o de un N, con su CSV de clave. Los dominios de los atributos salen de `src/ml/weka_schema.py` y los parámetros, de `src/ml/config_barrido.py`:
   ```
   python -m src.ml.exclusiones
   python -m src.ml.prepare_weka full
   python -m src.ml.prepare_weka <N>
   ```
6. **Weka.** Una clasificación suelta (validación cruzada de 10 particiones):
   ```
   java "-Duser.language=en" "-Duser.country=US" -Xmx4g -cp "<ruta>\weka.jar" weka.classifiers.trees.J48 -t data\weka\ddos_full.arff -x 10 -s 1 -v
   ```
   El barrido, que se puede reanudar (`j48`, `rf` o `part`), y su análisis:
   ```
   python -m src.ml.barrido_weka j48 [--variante sin_ipbytes] [--n 4 full] [--seeds 1]
   python -m src.ml.analisis_barrido j48
   ```
7. **MCC e IC95 por N** (Weka Experimenter, 10×10):
   ```
   python -m src.apartado1.modelos_por_n
   ```

### Escenario GNS3

1. **Captura en el laboratorio.** Desde la GNS3 VM se lanza `lab/router/prep.sh`, que copia `netem_random.py` y `legit_mix.ps1` al router y los comprueba. Después `ini.sh <k>` arranca netem (semilla 2000 + k) y tcpdump durante 720 s, y `fin.sh <k>` copia la captura y el registro de netem; k es el número de ejecución (`def_k`). La inundación con curl (serie 2b) usa `prep2.sh`, `ini2.sh` y `fin2.sh`. Los generadores de tráfico se ejecutan en los clientes.
2. **Zeek sobre la captura completa** (en WSL): `/opt/zeek/bin/zeek -C -r <pcap>`, con los logs en `prueba_fase1/zeek_def_<k>/` y `prueba_fase1/zeek_2b_<k>/`.
3. **Truncado, emparejamiento, etiquetado, ARFF, Weka (J48, y RF en N\*), MCC e IC95:**
   ```
   python -m src.validation.analisis_loo definitivas
   python -m src.validation.truncar_2b 2b_<k>
   python -m src.validation.analisis_2b modelo
   python -m src.validation.analisis_2b loo
   ```

## Tests

```
python -m src.capture.test_pcap_truncator
python -m src.labeling.test_label_conn
python -m src.ml.test_exclusiones
python -m src.ml.test_construir_arff
python -m src.ml.test_barrido_weka
python -m src.ml.test_analisis_barrido
python -m src.ml.test_variantes
python -m src.apartado1.test_metricas
```

## Estructura

```
src/
  capture/      truncador de pcaps (pcap_truncator.py) y sus tests
  labeling/     etiquetado de CICIDS2017 (label_conn.py) y del escenario (label_fase2.py), muestreo 1:1
  ml/           ARFF (prepare_weka.py, arff_fase2.py), dominios de atributos (weka_schema.py),
                parámetros (config_barrido.py), barrido de Weka y su análisis
  validation/   validación del truncador, logs de la rejilla, análisis LOO del escenario y serie 2b
  apartado1/    métricas, IC95 y modelos por N de CICIDS2017
  analysis/     caracterización de las ejecuciones definitivas, conexiones de los pilotos, contraste con Liu et al.
  legacy/       código de una fase anterior, que la cadena actual no usa
lab/            laboratorio GNS3
  router/       Dockerfile del router, prep/ini/fin (y prep2/ini2/fin2 para 2a y 2b), netem_random.py, viab2a.sh
  nginx/        Dockerfile del servidor y sitio web que sirve (site/)
  clients/      generadores de tráfico
                usados en los resultados de la memoria:
                  legit_mix.ps1           legítimo de def_1–def_8 y de 2b_1–2b_4
                  ataque2b_curl.ps1       atacante de la inundación con curl (serie 2b)
                bucle de Edge headless (serie 2a):
                  ataque2a_edge_viab.ps1  versión de la prueba de viabilidad
                  ataque2a_edge.ps1       versión para las ejecuciones 2a_1–2a_4, que no se realizaron
                no usados en los resultados de la memoria:
                  legit_loop.ps1          legítimo del piloto 1 (piloto01_v2 y piloto01_v3), descartado
                  ataque2_wrk.lua, ataque2_legit.py   de un diseño anterior
  cliente_ataque2/  no usado en los resultados de la memoria: Dockerfile del cliente Linux (wrk y Chromium
                headless con Playwright), de un diseño anterior
prueba_fase1/   análisis del escenario: ejecuciones_fase2.csv (datos de cada ejecución), registros de netem
                (netem_log_*.txt) y copias de los scripts del laboratorio usados en las ejecuciones
results/        salidas de la validación, de Weka y de los análisis
docs/
  bitacora.md                   registro cronológico de decisiones, hashes, versiones y resultados
  anexo_material.md             material para el anexo de la memoria
  anexo_commits_prerregistro.md commits de prerregistro
```

## Qué no está en el repositorio

- **Capturas pcap** (`*.pcap` y `data/` en `.gitignore`). CICIDS2017 se descarga de su web oficial, https://www.unb.ca/cic/datasets/ids-2017.html (`Friday-WorkingHours.pcap`, en `data/pcaps/`). Las capturas del escenario no se publican. Sus SHA-256 están en `prueba_fase1/ejecuciones_fase2.csv`, en la bitácora y en `docs/anexo_material.md`.
- **Logs de Zeek y ARFF** de `data/` y de `prueba_fase1/` (`zeek_*/`, `loeo*/`, `viab_a2/`). Se regeneran con la cadena.
- **Imágenes Docker del escenario** (`prueba_fase1/lab-images-1.tar`, `*.tar` en `.gitignore`). Su SHA-256 está en la bitácora.
- **CSV de Liu et al.** (`data/externo/liu2022/friday.csv`), usado en el contraste del etiquetado. Su procedencia está en la bitácora.
- **LOIC.** No se incluye ni el programa ni su configuración.

## Requisitos

Versiones de `docs/anexo_material.md`, apartado 1.1:

| Herramienta | Versión | Dónde |
|---|---|---|
| Python | 3.14.4 | `.venv` del proyecto (Windows); dependencias fijadas en `requirements.txt` |
| Scapy | 2.7.0 | `.venv` |
| pandas | 3.0.5 (numpy 2.5.1) | `.venv` |
| Java | OpenJDK 17.0.19 LTS (Amazon Corretto 17.0.19.10.1) | Windows |
| Weka | 3.8.6 | `C:\Program Files\Weka-3-8-6\weka.jar` |
| Zeek | 9.0.0 | `/opt/zeek/bin/zeek`, Ubuntu 22.04.1 LTS en WSL |
| tshark / capinfos | 3.6.2 (paquete 3.6.2-2) | Ubuntu 22.04.1 LTS en WSL |

```
pip install -r requirements.txt
```

El escenario usa GNS3 con la GNS3 VM y Docker. Las versiones de las imágenes `lab-router:1` y `lab-nginx:1` están en la bitácora.
