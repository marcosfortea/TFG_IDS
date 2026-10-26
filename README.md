# TFG: detección temprana de ataques con los N primeros paquetes de cada conexión

Trabajo de Fin de Grado. Mide cuántos paquetes de una conexión hacen falta para detectar un ataque. Cada conexión de CICIDS2017 se recorta a sus N primeros paquetes (N = 1..15 y flujo completo), se describe con Zeek y se clasifica con Weka.

El registro detallado de decisiones, validaciones y resultados está en [`docs/bitacora.md`](docs/bitacora.md).

## Pipeline

```
pcap CICIDS2017 ──editcap──> recorte ──Zeek -C──> conn.log de referencia ──label_conn──> CSV etiquetado ──prepare_weka──> ARFF ──> Weka
                                 │                        │
                                 └──── truncador (N) <────┘──> pcaps occ{k} ──Zeek -C──> conn.log por N
```

1. **Recorte** del pcap original con `editcap` (en WSL), por intervalo de tiempo UTC. Por ejemplo, la ventana del DDoS:
   ```
   TZ=UTC editcap -A "2017-07-07 18:50:00" -B "2017-07-07 19:25:00" Friday-WorkingHours.pcap ddos_ventana.pcap
   ```
2. **Zeek sobre el pcap completo** (en WSL). El `conn.log` resultante es el artefacto de referencia: fija las fronteras de cada conexión y no se regenera.
   ```
   wsl -d Ubuntu bash -lc "cd <directorio de trabajo> && /opt/zeek/bin/zeek -C -r <ruta>/data/pcaps/ddos_ventana.pcap"
   ```
   Se copia como `data/zeek/<pcap>_conn.log`.
3. **Etiquetado** de las conexiones (DDoS / BENIGN / EXCLUIDO, con motivo):
   ```
   python -m src.labeling.label_conn
   ```
4. **ARFF** para Weka. Primero se calculan las exclusiones adicionales del barrido (fragmentación IP y tráfico que no es TCP/UDP); después se construye el ARFF de `full` o de un N, con su CSV de clave. Los dominios de los atributos se toman de `src/ml/weka_schema.py`, nunca de los datos, y los parámetros de `src/ml/config_barrido.py`:
   ```
   python -m src.ml.exclusiones
   python -m src.ml.prepare_weka full
   python -m src.ml.prepare_weka <N>
   ```
5. **Truncado a N paquetes.** Cada paquete TCP/UDP se asigna a la conexión más reciente de su 5-tupla en el conn.log de referencia (en orden de llegada). La k-ésima conexión de cada 5-tupla se escribe en un pcap propio (`occ{k}`). Los paquetes se copian byte a byte:
   ```
   python -m src.capture.pcap_truncator <pcap> <conn.log de referencia> <prefijo de salida> <N>
   ```
6. **Zeek por N y validación del truncador.** Pasa Zeek por cada `occ{k}`, une los conn.log y los compara con la referencia:
   ```
   python -m src.validation.validate_truncator
   ```
7. **Clasificación** con Weka (validación cruzada de 10 particiones):
   ```
   java "-Duser.language=en" "-Duser.country=US" -Xmx4g -cp "<ruta>\weka.jar" weka.classifiers.trees.J48 -t data\weka\ddos_full.arff -x 10 -s 1 -v
   ```

Los comandos de Python se lanzan desde la raíz del repositorio. La propagación de etiquetas a los conn.log truncados (ARFF por N) y el script de barrido están pendientes (ver la sección «Pendiente» de la bitácora).

## Requisitos

- Windows con WSL (Ubuntu 22.04) con **Zeek 9.0.0** en `/opt/zeek/bin/zeek` y **tshark/editcap 3.6.2**.
- **Python 3.14** y las dependencias fijadas: `pip install -r requirements.txt`.
- **Java 17** (Amazon Corretto 17.0.19) y **Weka 3.8.6**.
- Los pcaps de CICIDS2017 (Friday-WorkingHours) en `data/pcaps/`.

## Tests

```
python -m src.capture.test_pcap_truncator
python -m src.labeling.test_label_conn
python -m src.ml.test_exclusiones
python -m src.ml.test_construir_arff
python -m src.ml.test_barrido_weka
```

Barrido de Weka sobre los ARFF por N (reanudable; `j48`, `rf` o `part`):

```
python -m src.ml.barrido_weka j48 [--n 4 full] [--seeds 1]
```

## Estructura

```
src/
  capture/      truncador de pcaps (pcap_truncator.py) y sus tests
  labeling/     lectura de conn.log y etiquetado (label_conn.py) y sus tests
  ml/           generación de ARFF (prepare_weka.py) y dominios de atributos (weka_schema.py)
  validation/   validación del truncador contra Zeek (validate_truncator.py)
  legacy/       código de una fase anterior, que el pipeline actual no usa
docs/
  bitacora.md   registro cronológico de decisiones, hashes, versiones y resultados
results/        salidas de la validación y de Weka
data/           no versionado: pcaps/, zeek/, labeled/, weka/, truncados/
```
