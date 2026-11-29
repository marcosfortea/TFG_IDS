# Bitácora del TFG

Registro cronológico de decisiones técnicas y cambios, para usar como base al redactar la memoria.

## 2026-09-12 — Corrección de `capturer.py`

- `print(f"IP Origen:", ip_origen)` no interpolaba: la f-string sin `{}` imprimía el texto literal seguido de la variable como argumento aparte de `print`, no un valor formateado dentro de la cadena. Se corrigió a `print(f"IP Origen: {ip_origen}")` en todos los campos.
- Sin captura, `Ctrl+C` durante `sniff()` producía un traceback sin controlar. Se añadió manejo de `KeyboardInterrupt`.
- Sin permisos de administrador/root, `sniff()` lanza `PermissionError` con un traceback de Scapy poco claro. Se añadió un mensaje explícito.

## 2026-09-12 — Conexión del pipeline capture → flow → features

Antes de este cambio, `capturer.py` solo imprimía cada paquete por pantalla; `FlowManager` (agrupación en flujos bidireccionales por 5-tupla) y `FeatureExtractor` (duración, tasa, tamaños medios) existían pero no estaban conectados entre sí ni con la captura.

- `process_packet` en `capturer.py` ahora filtra paquetes sin IP o con protocolo distinto de TCP/UDP (que `FlowManager` no soporta) y pasa el resto a una instancia compartida de `FlowManager`.
- Se añadió `print_summary()`, que al terminar la captura recorre los flujos acumulados y muestra las features calculadas por `FeatureExtractor` para cada uno.
- Se creó `src/capture/__init__.py`, que faltaba y rompía el import como paquete (`from src.capture.capturer import ...`).
- Se creó `src/demo_pipeline.py`: una demo que no necesita privilegios de administrador ni tráfico real. Construye paquetes sintéticos en memoria con Scapy (`IP()/TCP()/UDP()`, nunca enviados a la red) y los pasa por el mismo `process_packet`/`print_summary` que usa la captura real, para verificar que la cadena completa (captura → flujo → features) funciona de forma repetible y sin depender del entorno.
  - Ejecución: `python -m src.demo_pipeline`.
  - Resultado de prueba: 4 paquetes sintéticos (3 TCP entre las mismas IPs/puertos, 1 UDP sin respuesta) se agruparon correctamente en 2 flujos, con `spkts`/`dpkts` y tamaños medios coherentes con las direcciones forward/backward.

## 2026-09-13 — Instalación y verificación de Npcap

- Sin Npcap, `sniff()` de Scapy no puede capturar en Windows porque no existe ningún driver que exponga las interfaces de red en modo captura/raw — falla al iniciar la captura.
- Tras instalar Npcap, se verificó su funcionamiento sin necesitar una segunda terminal: `Get-Service npcap` devuelve estado `Running`, y `Get-NetAdapter` confirma que las interfaces (Wi-Fi, Ethernet, adaptadores virtuales de VMware/Cisco AnyConnect) están visibles.
- Sigue siendo necesario ejecutar `python -m src.capture.capturer` desde una terminal con permisos de administrador — Npcap resuelve la falta de driver, pero no sustituye el requisito de privilegios elevados (ese es el `PermissionError` que ya se maneja en el propio script).

## 2026-09-13 — Exportación de flujos a CSV en tres bloques

Hasta ahora las features solo se imprimían por pantalla (`print_summary`) y se perdían al cerrar el programa; no había forma de persistirlas para entrenar o comparar con UNSW-NB15.

- Se creó `src/features/csv_exporter.py` con `export_flows_to_csv(flows, output_path)`, que recibe una lista de flujos cerrados y escribe un CSV con tres bloques de columnas, fijados ya en nombre y orden aunque no todos tengan datos todavía:
  - **Identificación** (`flow_id, src_ip, src_port, dst_ip, dst_port, proto_num, start_time, end_time`): nunca se usa como feature del modelo. Se guarda solo para etiquetar y depurar — en un entorno sintético la IP identificaría la máquina atacante y el modelo aprendería la IP en vez del patrón de ataque, así que se excluye deliberadamente del bloque de features. Es un argumento a incluir en la memoria/defensa.
  - **Etapa de observación** (`stage, observed_pkts, observed_bytes, elapsed_time`): `stage` vale siempre `"full"` en esta fase. Se añade ya la columna, vacía de significado por ahora, para no tener que reescribir el esquema del CSV ni el código de carga cuando en la Fase 3 se introduzcan ventanas parciales (`n1, n2, n3, n5, n10...`).
  - **Features + etiquetas** (nomenclatura UNSW-NB15: `dur, proto, service, state, spkts, dpkts, sbytes, dbytes, rate, sttl, dttl, sload, dload, sinpkt, dinpkt, sjit, djit, swin, dwin, stcpb, dtcpb, tcprtt, synack, ackdat, smean, dmean, attack_cat, label`): de momento solo las 8 que ya calcula `FeatureExtractor` (`dur, spkts, dpkts, sbytes, dbytes, rate, smean, dmean`) llevan valor; el resto se escribe vacío a propósito, para fijar el esquema completo desde ya y añadir el cálculo del resto por tandas sin volver a tocar el CSV.
  - Nota para el trabajo futuro: `synack`, `ackdat` y `tcprtt` se derivan del handshake TCP, es decir, están disponibles ya en el tercer paquete del flujo — son candidatas naturales para detección muy temprana (antes de que el flujo termine), lo cual es un argumento a desarrollar en la memoria.
- `capturer.py` gana `capture_and_export(duration_seconds, output_path)`, que captura durante un tiempo fijo (`sniff(..., timeout=...)`) y exporta los flujos acumulados con `export_flows_to_csv`.
- Test offline (`src/features/test_csv_exporter.py`): genera flujos sintéticos, exporta a un CSV temporal, y comprueba con asserts que las columnas y el orden coinciden con el esquema, que el número de filas coincide con el número de flujos, que `stage` es siempre `"full"` y que una feature no implementada (`attack_cat`) queda vacía. No necesita permisos ni tráfico real.
- Test manual con tráfico real (`src/capture/test_capture_export_live.py`): captura 30 segundos de tráfico local, exporta a `flows_test.csv` y comprueba con `pandas.read_csv` que el número de filas coincide con el número de flujos cerrados. Requiere administrador/root y Npcap, por lo que no se ejecuta en automático — hay que correrlo manualmente con `python -m src.capture.test_capture_export_live`.

## 2026-09-13 — Lectura de pcaps (UNSW-NB15) sin captura en vivo

El dataset UNSW-NB15 se distribuye también como pcaps de tráfico ya etiquetado (~1 GB cada uno). Hasta ahora el pipeline solo aceptaba paquetes en vivo desde `sniff()`; para poder generar CSVs de entrenamiento a partir de esos pcaps hacía falta una ruta de entrada alternativa que reutilizase el mismo `FlowManager`/`FeatureExtractor`/`export_flows_to_csv`.

- `FlowManager.close_all_flows()` (nuevo): vacía `self.flows` y devuelve la lista de flujos acumulados. Hasta ahora `FlowManager` no tenía ningún concepto de "cerrar" un flujo — simplemente los acumulaba indefinidamente en el diccionario. Al terminar de leer un pcap no hay más paquetes que puedan llegar, así que todos los flujos abiertos se consideran cerrados en ese punto.
- `capturer.process_packet(packet, manager=None)`: se le añadió el parámetro opcional `manager` (por defecto el `FlowManager` global del módulo) para poder reutilizar exactamente la misma lógica de parseo de paquetes (extraer IPs/puertos/protocolo desde el objeto Scapy) tanto desde la captura en vivo como desde la lectura de un pcap, sin duplicar código.
- `src/capture/pcap_reader.py` — `read_pcap_and_export(pcap_path, output_path)`: crea un `FlowManager` propio (aislado del de la captura en vivo), itera el pcap con `PcapReader` (no `rdpcap`) para no cargar el fichero completo en memoria — importante porque los pcaps de UNSW-NB15 pesan del orden de 1 GB y `rdpcap` los cargaría enteros en RAM de golpe —, alimenta cada paquete al `FlowManager`, y al llegar al final cierra todos los flujos pendientes y los exporta con `export_flows_to_csv`.
- Test (`src/capture/test_pcap_reader.py`): genera un pcap sintético en disco con `wrpcap` (3 flujos conocidos: TCP con 2 paquetes forward + 1 backward, UDP con 1 paquete sin respuesta, TCP con 1 forward + 1 backward), lo lee con `read_pcap_and_export`, y comprueba con asserts que el CSV resultante tiene el número de filas esperado y que `spkts`/`dpkts` de cada flujo coinciden exactamente con los paquetes construidos. No necesita red ni permisos de administrador — es una prueba totalmente offline sobre fichero.

## 2026-09-13 — Cierre de flujos por inactividad, contador de paquetes y más casos de test

**Timestamps del paquete, no reloj del sistema.** Antes, `Flow.start_time`/`end_time` se fijaban con `time.time()`: en captura en vivo eso era razonable, pero al leer un pcap con `PcapReader` los paquetes se procesan casi instantáneamente uno detrás de otro, así que `duration()` habría dado siempre ~0 independientemente del tiempo real transcurrido entre paquetes en la red. Se cambió `Flow.add_packet(packet_size, direction, timestamp=None)` para que `start_time`/`end_time` se fijen con el timestamp del paquete (si no se pasa ninguno, cae a `time.time()` para no romper las llamadas existentes). `capturer.process_packet` ahora extrae `float(packet.time)` — en Scapy es el timestamp real de captura tanto en `sniff()` en vivo como en `PcapReader` (viene de la cabecera del frame del pcap) — y lo pasa hasta `Flow`.

**Cierre por timeout de inactividad (`FlowManager`).** Un flujo no tiene forma de saber que "ha terminado" salvo por inferencia: si no llega ningún paquete suyo durante mucho tiempo, se asume cerrado. Se añadió `FlowManager(timeout_seconds=120)` (constante `DEFAULT_TIMEOUT_SECONDS`, el valor que usan CICFlowMeter y Argus — defendible y comparable en la memoria). En cada paquete procesado, antes de buscar su flujo, `_expire_inactive_flows(timestamp)` recorre los flujos abiertos y mueve a `self.closed_flows` los que llevan más de `timeout_seconds` sin recibir un paquete (comparando contra el timestamp del paquete actual, no un reloj independiente — es la única noción de tiempo disponible al leer un pcap). Si después llega un paquete con la misma 5-tupla, como esa entrada ya no está en `self.flows`, se crea un flujo nuevo: por eso un hueco largo en la misma conexión genera dos filas en el CSV, no una. `close_all_flows()` ahora devuelve `closed_flows + flujos aún abiertos` y limpia ambos, así que sigue siendo el único método que hay que llamar al terminar de leer el fichero para no perder ningún flujo (ni los cerrados por timeout durante la lectura, ni los que seguían abiertos al llegar al final).
  - Nota de rendimiento: `_expire_inactive_flows` recorre todos los flujos abiertos en cada paquete (O(n) por paquete). Es correcto pero no óptimo si hay muchísimos flujos concurrentes; queda marcado con un comentario `ponytail:` en el código como candidato a optimizar con una cola ordenada por última actividad si algún pcap grande de UNSW-NB15 lo necesita.
  - `capture_and_export` (captura en vivo) también se cambió para exportar con `flow_manager.close_all_flows()` en vez de `list(flow_manager.flows.values())`, para no perder los flujos que hayan expirado por timeout durante una captura larga.

**Contador de paquetes.** `capturer.process_packet` ahora devuelve un motivo (`"procesado"`, `"no_ip"`, `"no_tcp_udp"`, `"malformado"`, esta última si la extracción de campos lanza una excepción inesperada) en vez de simplemente `return`. `read_pcap_and_export` en `pcap_reader.py` tabula esos motivos y ahora devuelve `(flows, counters)` en vez de solo `flows`, e imprime el desglose (leídos, procesados, descartados por motivo) al terminar.

**Test ampliado (`src/capture/test_pcap_reader.py`)**, todo con pcaps sintéticos generados con `wrpcap`, fijando el timestamp de cada paquete manualmente (`packet.time = ...`) para controlar exactamente los huecos de tiempo sin tener que esperar de verdad ni depender del reloj de la máquina:
  - Flujo unidireccional (solo origen→destino) → `dpkts == 0`.
  - Flujo de un solo paquete → una fila, `dur == 0` exacto (posible precisamente porque `start_time`/`end_time` ahora usan el timestamp del paquete: con un único paquete ambos valen lo mismo).
  - Paquete ARP mezclado con paquetes TCP → se cuenta como descartado (`sin_ip`), y el resto de paquetes se procesan sin excepción. Los paquetes de esta prueba se generan con capa `Ether()` de por medio (no solo `IP()/TCP()` sueltos) porque un pcap tiene un único linktype global: mezclar tramas Ethernet con paquetes IP "crudos" en el mismo fichero haría que Scapy interpretase mal unos u otros al releerlos.
  - Misma 5-tupla con un hueco mayor que `DEFAULT_TIMEOUT_SECONDS` entre dos paquetes → se generan dos flujos separados (2 filas), validando el cierre por timeout.
  - Los tres casos del test anterior (3 flujos conocidos) se conservan como caso de regresión.

Todos los tests pasan sin red ni privilegios de administrador. También se reejecutaron `demo_pipeline`, `test_csv_exporter`, `test_directions` y `test_feature_extractor` para confirmar que el cambio de firma (`timestamp` opcional) no rompe nada. `test_flow.py` y `test_manager.py` ya fallaban antes de esta sesión por un import roto (`from flow...` en vez de `from src.flow...`) — no relacionado con este cambio, queda pendiente de corregir si se pide.

## 2026-09-13 — Imports rotos arreglados y barrido de timeout pasado a periódico

**A. `test_flow.py` y `test_manager.py`.** Los dos importaban con `from flow...` en vez de `from src.flow...`, algo que ya estaba roto antes de esta sesión (no lo causó ningún cambio reciente) y que los dejaba fuera de cualquier ejecución de la batería de tests. Se corrigió el import en ambos. `test_flow.py` además llamaba a `flow.add_packet(1000)` sin el argumento `direction`, que nunca ha tenido valor por defecto — se completó como `add_packet(1000, "forward")`. `test_manager.py` no necesitó más cambios: como `Flow.add_packet` y `FlowManager.process_packet` reciben `timestamp` como parámetro opcional, las llamadas antiguas sin timestamp siguen funcionando igual que antes. Los dos tests se ejecutaron y pasan.

**B. El barrido de inactividad recorría todos los flujos, pero en cada paquete.** La sesión anterior implementó correctamente que el barrido revisa *todos* los flujos abiertos (no solo el del paquete entrante), así que un flujo inactivo sí llegaba a expirar — pero al ejecutarse en cada llamada a `process_packet`, el coste era O(n) por paquete, con n = número de flujos concurrentes. Con pcaps de UNSW-NB15 de ~1 GB y potencialmente cientos de miles de flujos abiertos a la vez, eso habría anulado la ventaja de usar `PcapReader` en modo iterador: la lectura sería O(1) en memoria pero el procesado se volvería cuadrático en el peor caso.

Se cambió a un barrido periódico: `FlowManager` ahora acepta `sweep_interval` (por defecto `DEFAULT_SWEEP_INTERVAL = 1000`) y solo llama a `_expire_inactive_flows` cada `sweep_interval` paquetes procesados, no en cada uno. Que un flujo tarde hasta `sweep_interval` paquetes en expirar formalmente no afecta a la corrección final: `close_all_flows()` sigue recogiendo al terminar el fichero cualquier flujo que quedara sin barrer, así que ningún flujo se pierde ni se exporta de menos — solo cambia el momento en que la memoria se libera durante la lectura, que es justamente lo que hacía falta optimizar.

- `read_pcap_and_export` gana el parámetro opcional `sweep_interval`, que reenvía al `FlowManager` que crea internamente.
- El caso 4 del test (`test_pcap_reader.py`, hueco > timeout en la misma 5-tupla) tuvo que pasar `sweep_interval=1` explícitamente: con el valor por defecto de 1000 y solo 3 paquetes en ese pcap sintético, el barrido nunca se habría llegado a disparar dentro del test. `sweep_interval=1` reproduce el barrido por-paquete de antes, que es lo que hace falta para un pcap tan pequeño; en producción se deja el valor por defecto.

Se reejecutó toda la batería de tests (`test_pcap_reader`, `test_csv_exporter`, `test_flow`, `test_manager`, `test_directions`, `test_feature_extractor`, `demo_pipeline`) y todos pasan.

## 2026-09-13 — Nuevas features (proto, sttl, dttl, sload, dload) y fix de conteo de bytes (Argus/UNSW-NB15)

**Bug de conteo de bytes, encontrado al verificar lo pedido.** `capturer.py` calculaba `longitud = len(packet)`, que en Scapy mide la trama completa tal como se capturó: si el paquete viene con cabecera Ethernet (siempre, tanto en `sniff()` en vivo como en un pcap real de NIC), esos 14 bytes de Ethernet se sumaban a `sbytes`/`dbytes`. Argus — y por tanto UNSW-NB15, que se generó con Argus — cuenta el tamaño **a nivel IP** (cabecera IP + payload, sin la capa de enlace). Con el bug, cualquier comparación de `sbytes`/`dbytes`/`sload`/`dload` contra el dataset oficial en la Fase 3 habría estado sistemáticamente desviada en +14 bytes por paquete. Se cambió a medir la longitud a partir de la capa IP en vez de la trama completa.
  - Primer intento, `packet[IP].len` (el campo "Total Length" de la propia cabecera IP): correcto para tráfico real (capturado o leído de un pcap, donde el paquete siempre está disecado desde bytes de verdad), pero **rompió `demo_pipeline.py`**, que construye paquetes en memoria con `IP()/TCP()` y los pasa directamente a `process_packet` sin serializarlos nunca. En Scapy, `.len` es un campo calculado que vale `None` hasta que el paquete se serializa y **se vuelve a disecar** desde esos bytes (serializar solo no basta: `bytes(pkt)` no reescribe `pkt.len`). Al ser `None`, la comparación `packet_size < 0` en `FlowManager.process_packet` lanzaba `TypeError`, capturado por el `except Exception` genérico como "malformado" — resultado: 0 flujos exportados en la demo, sin ningún error visible.
  - Se cambió a `len(packet[IP])`: mide lo mismo (bytes desde la capa IP en adelante) pero lo calcula al vuelo construyendo la representación en bytes de esa capa, así que funciona igual de bien con paquetes recién creados en memoria que con paquetes disecados desde una captura real. Verificado que da el mismo valor (40 bytes para un `IP()/TCP()` sin payload ni opciones) en ambos casos.
  - Moraleja para la memoria: cualquier feature calculada a partir del tamaño de paquete debe medirse igual en captura en vivo, en lectura de pcap **y** en cualquier prueba sintética en memoria — los tres caminos pasan por el mismo `process_packet`, pero Scapy no garantiza que todos los campos de un paquete tengan el mismo comportamiento en los tres casos.

**Features nuevas en `FeatureExtractor`:**
- `proto`: `flow.protocol.lower()` — para que coincida con la nomenclatura en minúsculas de UNSW-NB15 (`tcp`, `udp`...).
- `sttl` / `dttl`: TTL del **primer** paquete de cada dirección, no la media — en UNSW-NB15 es prácticamente constante dentro de un mismo flujo, así que promediar no aportaría nada y complicaría el cálculo. `Flow` ahora recibe `ttl` en `add_packet(packet_size, direction, timestamp=None, ttl=None)` y solo lo guarda la primera vez que ve un paquete en cada dirección (`self.sttl`/`self.dttl` empiezan en `None`). Si una dirección no ha visto ningún paquete (flujo unidireccional), `FeatureExtractor` expone `0` en vez de `None`, para no romper la exportación a CSV ni el `pandas.read_csv` posterior.
- `sload` / `dload`: bits por segundo (`sbytes * 8 / dur`, `dbytes * 8 / dur`). Decisión: si `dur == 0` (un flujo de un único paquete, que es el único caso en que puede pasar dado que `dur` usa el timestamp del primer y último paquete), el valor se fija explícitamente a `0`, nunca `inf` ni `NaN` — dividir por cero en este contexto no tiene una "tasa por segundo" que reportar, y dejar pasar un `inf`/`NaN` al CSV rompería silenciosamente cualquier librería de ML aguas abajo que no lo espere explícitamente.
- `capturer.process_packet` ahora también extrae `ttl = packet[IP].ttl` y lo pasa hasta `Flow` a través de `FlowManager.process_packet(..., ttl=None)`. A diferencia de `.len`, el campo `ttl` de Scapy sí tiene un valor por defecto real (64) incluso en paquetes recién construidos sin serializar, así que no sufre el mismo problema que `.len`.
- `csv_exporter.py`: `proto, sttl, dttl, sload, dload` pasan de columnas vacías a columnas con valor real en `_IMPLEMENTED_FEATURES`.

**Test (`src/capture/test_pcap_reader.py`, casos 1, 2 y 5 nuevo):**
- Caso 1 (unidireccional) ampliado: además de `dpkts == 0`, ahora comprueba `dttl == 0` y `dload == 0`.
- Caso 2 (un solo paquete) ampliado: además de `dur == 0`, comprueba `sload == 0` y `dload == 0`.
- Caso 5 (nuevo): flujo con bytes y timestamps elegidos a mano — 2 paquetes TCP/IP sin payload ni opciones (40 bytes cada uno, verificado con `PcapReader`, no asumido) hacia un lado y 1 hacia el otro, con timestamps que dan `dur = 2.0 s` exactos. Se comprueba que `sload == 320.0` y `dload == 160.0` bit/s exactamente (`sbytes=80`, `dbytes=40`), además de `proto == "tcp"` y `sttl == dttl == 64` (el TTL por defecto de Scapy).

Toda la batería de tests (`test_pcap_reader`, `test_csv_exporter`, `demo_pipeline`, `test_flow`, `test_manager`, `test_directions`, `test_feature_extractor`) se reejecutó tras el arreglo del bug de `len(packet[IP])` y todo pasa.

## 2026-09-16 — Fase 2, paso 1: inspección de UNSW-NB15 train/test

`src/ml/inspect_dataset.py` (creado por el usuario, reemplaza a `check_dataset.py`).

**Forma de los conjuntos** — coincide con lo esperado, confirma que es el dataset oficial correcto:
- TRAIN: `(175341, 45)`
- TEST: `(82332, 45)`
- 45 columnas, con `attack_cat` y `label` al final (misma lista que ya se había visto en `check_dataset.py`).

**Distribución de clases (`attack_cat`)** — desbalance fuerte, como se esperaba:

| Clase | train (filas) | train (%) | test (filas) | test (%) |
|---|---|---|---|---|
| Normal | 56000 | 31.94 | 37000 | 44.94 |
| Generic | 40000 | 22.81 | 18871 | 22.92 |
| Exploits | 33393 | 19.04 | 11132 | 13.52 |
| Fuzzers | 18184 | 10.37 | 6062 | 7.36 |
| DoS | 12264 | 6.99 | 4089 | 4.97 |
| Reconnaissance | 10491 | 5.98 | 3496 | 4.25 |
| Analysis | 2000 | 1.14 | 677 | 0.82 |
| Backdoor | 1746 | 1.00 | 583 | 0.71 |
| Shellcode | 1133 | 0.65 | 378 | 0.46 |
| Worms | 130 | 0.07 | 44 | 0.05 |

**Las proporciones train/test NO son parecidas**, y no por simple ruido de muestreo: si el split fuera una partición aleatoria estratificada, cada clase debería aparecer en test con un recuento cercano a `filas_train * (82332/175341) ≈ filas_train * 0.4696`. Al comprobarlo:
- `Normal` aparece en test un ~41% por encima de lo esperado (más peso relativo en test).
- `Generic` aparece casi exactamente como lo esperado (ratio ≈ 1.0).
- Las 8 clases restantes (`Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, Worms`) aparecen todas con un recuento ≈ 0.71 veces el esperado — de forma sorprendentemente uniforme entre sí, pero sistemáticamente por debajo.

Conclusión para tener en cuenta al evaluar modelos en la Fase 2: el cambio de proporciones entre train y test (sobre todo el peso mucho mayor de `Normal` en test) puede mover las métricas agregadas (accuracy, precision/recall por clase) solo por el cambio de base rate, no por diferencias reales de generalización del modelo. Al interpretar resultados hay que mirar métricas por clase (F1 por clase, matriz de confusión), no solo el agregado.

## 2026-09-16 — Fase 2, pasos 1-6: inspección completa de `inspect_dataset.py`

Script ampliado con todos los pasos pedidos (tabla comparativa train/test, tipos/nulos/rangos, categóricas, cobertura train/test, fuga de información, ficheros auxiliares). Ejecutado entero sin errores ni warnings. Resumen de lo que importa para decisiones de la Fase 2 (el detalle completo, columna a columna, está en la salida del script, no se transcribe aquí entero):

**Paso 2 — buenas noticias para el preprocesado**: cero nulos, cero valores negativos, cero infinitos y cero columnas numéricas constantes en las 45 columnas de train. Tampoco hay celdas vacías o solo-espacios en `proto`, `service`, `state` ni `attack_cat`. El problema de `ct_ftp_cmd` con espacios en blanco que avisó el tutor **no aparece** en `UNSW_NB15_training-set.csv`/`testing-set.csv` — esa columna ya viene como `int64` limpio en estos ficheros concretos (train/test-set, no los csv en bruto `UNSW-NB15_1-4.csv`, que no se han inspeccionado celda a celda todavía).

**Paso 3/4 — categóricas, cobertura train/test**: `proto` tiene 133 valores en train y 131 en test; `icmp` y `rtp` solo aparecen en train, nunca en test (dirección inofensiva: un encoder ajustado con train nunca verá esos dos valores en test). `state` es el caso preocupante: `ACC` y `CLO` aparecen en **test pero no en train** (afectan a 5 filas de test, 0.01%) — si se ajusta un `OneHotEncoder` (o similar) solo con las categorías de train, esas filas producirían una categoría no vista en inferencia. Hay que usar `handle_unknown="ignore"` (o equivalente) al codificar `state`, no dar por hecho que train cubre todo el vocabulario de test.

**Paso 5 — fuga de información, el hallazgo más importante de esta sesión**:
- `attack_cat` vs `label`: consistente al 100% (`label=0` solo en `Normal`, `label=1` en el resto) — sin sorpresas, confirma que `label` es derivado directamente de `attack_cat`.
- **`id` no es una clave global ni debe usarse como feature.** Es simplemente el número de fila dentro de cada fichero: train va de 1 a 175341 (su propio `shape[0]`) y test va de 1 a 82332 — **vuelve a empezar en 1**, no continúa la numeración de train. Además, agrupando por `attack_cat`, el rango de `id` de `Generic` (117205–175341) no se solapa nada con el de `Normal` (1–115964): los ficheros **no están barajados aleatoriamente**, hay bloques de categorías concentrados en ciertos rangos de `id`. Consecuencia práctica: si en la Fase 2 se hace cualquier partición manual adicional (p.ej. validación dentro de train), hay que barajar explícitamente (`shuffle=True` / `train_test_split` con `shuffle`) y nunca usar `id` como feature — codificaría directamente el orden de concatenación del fichero, que está correlacionado con la clase.
- **Duplicados masivos dentro de cada split, ignorando `id`**: 67601 filas duplicadas en train (~38.5% del total) y 26387 en test (~32.1%). Es decir, más de un tercio de las filas de train son copias exactas (en las 44 columnas de features) de otra fila del propio train. Esto es una característica conocida de UNSW-NB15 (muchos flujos de un mismo tipo de tráfico producen el mismo vector de características), no un error de este script — pero es crítico tenerlo en cuenta: cualquier validación cruzada aleatoria dentro de train sin deduplicar filtraría virtualmente las mismas filas entre entrenamiento y validación, inflando las métricas de forma artificial.
- **Fuga train↔test real, no solo dentro de cada split**: 4247 filas de test (~5.16% del test) son idénticas, columna a columna (sin `id`), a alguna fila de train. El split oficial train/test de UNSW-NB15 no es perfectamente disjunto en el espacio de features. Es una limitación conocida y citable del dataset (mencionada en la literatura sobre UNSW-NB15), no algo introducido aquí. Hay que documentarlo como limitación en la memoria y decidir en la Fase 2 si se reportan también métricas sobre una versión deduplicada del split, además de las del split oficial.

**Paso 6 — ficheros auxiliares**:
- `NUSW-NB15_features.csv` (latin-1, se confirma que UTF-8 falla con `UnicodeDecodeError` como avisó el tutor) documenta el esquema de **49 columnas** de los csv en bruto (`UNSW-NB15_1.csv`...`_4.csv`): incluye `srcip, sport, dstip, dsport, Stime, Ltime` y usa nombres con mayúsculas distintas a los de train/test-set (`Sload` vs `sload`, `Spkts` vs `spkts`...) e incluso un nombre con typo (`ct_src_ ltm`, con espacio). **Es un esquema distinto al de `UNSW_NB15_training-set.csv`/`testing-set.csv`** (45 columnas, sin IP/puertos/timestamps, con `id` en su lugar) — los 45 de train/test-set son una versión ya derivada/curada de estas 49. Relevante para la Fase 3: al procesar los pcaps y comparar contra estos csv en bruto o contra Argus, hay que mapear nombres (case-insensitive + el typo del espacio) y tener presente que `srcip/dstip/sport/dsport` sí existen ahí (útiles para el emparejamiento por 5-tupla con el GT), a diferencia de train/test-set.
- `UNSW-NB15_1.csv`: confirmado que no tiene cabecera (`header=None` necesario) y tiene 49 columnas, consistente con `NUSW-NB15_features.csv`. La columna 47 (`attack_cat`) sale `NaN` para tráfico normal en vez de una cadena vacía, y la 48 (`label`) es `0`/`1` — a tener en cuenta al parsear en la Fase 3.

## 2026-09-16 — Cierre del paso 1: conflictos de etiqueta y cobertura de categóricas

**Conflictos de etiqueta (mismo vector de features en `feature_cols` = todas las columnas menos `id`, `attack_cat`, `label`, distinta `attack_cat`).** Para no agrupar el dataset entero por rendimiento, primero se filtran solo las filas duplicadas en `feature_cols` (`duplicated(keep=False)`) y se agrupa solo sobre esas.

- **train**: 1772 grupos de vectores idénticos con más de una clase, 30528 filas afectadas (17.41% del total). **Techo teórico de accuracy: 90.75%** (sumando, por cada grupo, el recuento de su clase mayoritaria, y contando enteras las filas sin duplicado, todo dividido entre el total de filas).
- **test**: 575 grupos en conflicto, 8809 filas (10.7%). Techo teórico: 93.6%.
- Es un límite duro del propio dataset, no del modelo: con este conjunto de 41 features, ningún clasificador —por bueno que sea— puede superar ese techo, porque hay filas con exactamente las mismas features etiquetadas con clases distintas. Da una referencia realista de qué accuracy es "buena" en la Fase 2: acercarse al 90.75% en train es prácticamente óptimo, no hace falta (ni es posible honestamente) apuntar a algo más alto ahí.
- Las combinaciones de clases en conflicto más frecuentes son sorprendentemente grandes: en train, una combinación de 6 clases (`Analysis, Backdoor, DoS, Exploits, Fuzzers, Reconnaissance`) comparte vector de features en 16618 filas — un 9.5% de todo el train. Sugiere que, con esta granularidad de features, varias categorías de ataque son indistinguibles en una fracción no trivial del dataset. Relevante para interpretar la matriz de confusión de la Fase 2: confusiones entre esas clases concretas pueden no ser un fallo del modelo sino del propio espacio de features.

**Cobertura acumulada de `proto`, `service`, `state` (train), vía `value_counts(normalize=True).cumsum()`:**

| Columna | valores para 90% | 95% | 99% | 99.9% | total valores |
|---|---|---|---|---|---|
| proto | 4 | 43 | 113 | 129 | 133 |
| service | 3 | 5 | 7 | 9 | 13 |
| state | 2 | 3 | 4 | 4 | 9 |

- `proto` tiene una cola larguísima: 113 de sus 133 valores hacen falta para llegar al 99%, y la inmensa mayoría de esos son protocolos con una sola fila en todo train (0.06% cada uno — icmp variantes exóticas, protocolos de routing, etc.). Un one-hot directo sobre `proto` generaría más de 100 columnas casi vacías. Decisión para la Fase 2: agrupar los protocolos poco frecuentes (fuera del top ~10, que ya cubren >95%) en una categoría `otro` antes de codificar, en vez de mantener las 133 categorías.
- `service` y `state` están mucho más concentrados (7 y 4 valores cubren el 99% respectivamente) — no necesitan el mismo tratamiento, se pueden codificar tal cual.

## 2026-09-16 — Fase 2: `src/ml/preprocessing.py` (funciones reutilizables, sin entrenar todavía)

Funciones separadas para poder reutilizarlas igual en la Fase 2 (CSV oficial) y en la Fase 3 (dataset propio), sin acoplar la lectura de datos al ajuste del preprocesador ni al entrenamiento:
- `cargar_split(ruta)`, `separar_X_y(df)` (con `ValueError` claro si falta `attack_cat`, para detectar pronto un CSV con el esquema equivocado).
- `construir_preprocesador()`: `ColumnTransformer` sin ajustar — `OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=0.001, sparse_output=False)` sobre `proto/service/state`, `remainder="passthrough"` para las numéricas (sin escalar todavía; añadir un `StandardScaler` más adelante es sustituir ese `"passthrough"` por un `Pipeline`, no reestructurar nada).
- `ajustar_y_guardar` / `cargar_y_aplicar`: separan explícitamente `fit` (solo con train) de `transform` (train y test), guardando con `joblib` en vez de volver a llamar a `fit` cada vez — evita la fuga clásica de ajustar el encoder también con test.

**`min_frequency=0.001` en la práctica**, ejecutando `python -m src.ml.preprocessing` (train (175341, 45) → X con 42 columnas tras quitar `id/label/attack_cat`, de las cuales 39 numéricas + 3 categóricas):
- `proto`: 133 valores distintos → 16 columnas one-hot (15 categorías individuales con ≥0.11% + 1 columna "infrequent" agrupando el resto). Coincide exactamente con el corte que ya se había visto en el cierre del paso 1 (los valores con 0.06% quedan todos agrupados).
- `service`: 13 valores → 9 columnas.
- `state`: 9 valores → 5 columnas (`INT, FIN, CON, REQ` individuales + 1 "infrequent" agrupando `RST, ECO, PAR, URN, no`).
- Total: 39 (passthrough) + 16 + 9 + 5 = **69 columnas** en `X_train_t`/`X_test_t`, mismo número en ambos (`(175341, 69)` y `(82332, 69)`) — confirma que el encoder ajustado solo con train generaliza a test sin generar columnas nuevas ni perder ninguna.
- Preprocesador guardado en `models/preprocesador.joblib`.

## 2026-09-19 — CAMBIO DE RUMBO (aprobado con el tutor el 19/09/2026)

Reorientación completa tras reunión con el tutor. Detalle completo en `00_CONTEXTO_TFG.md` y `01_PLAN_TFG.md` (un nivel por encima de este repo, en `TrabajoFinalGrado/`). Resumen para esta bitácora:

- **Dataset**: UNSW-NB15 → **CICIDS2017** (pendiente de confirmación final, pero es la dirección de trabajo).
- **Herramientas**: el pipeline propio de extracción de características se sustituye por **Zeek** (extracción) + **Weka** (clasificación), por indicación expresa del tutor de usar herramientas existentes.
- **Objetivo**: ya no es "clasificar antes de que acabe el flujo" en general, sino **determinar el número mínimo N de paquetes necesario para detectar cada tipo de ataque** (DoS/LOIC, SSH-Patator, y PortScan si hay tiempo).
- **Código propio**: se reduce a una sola pieza, el **truncador de flujos** — la parte que ninguna herramienta existente ofrece (Zeek/CICFlowMeter/Argus procesan siempre el flujo completo, no "los primeros N paquetes").
- **`FeatureExtractor` y `csv_exporter` (esquema UNSW-NB15) quedan apartados**, no se borran: Zeek asume la extracción de características; `FeatureExtractor` se conserva como posible validación cruzada contra Zeek más adelante (el propio bug de los 14 bytes de Ethernet en `sload`, encontrado y corregido en esta bitácora el 13/09, es el tipo de discrepancia que esa validación destaparía).
- **Se conservan y cambian de papel**: `Flow`, `FlowManager` y `pcap_reader` — pasan a ser el núcleo del truncador, sin modificarse todavía.
- **`inspect_dataset.py` y todo el trabajo sobre UNSW-NB15 queda sin uso** (no se borra, documentado por si se retoma).

## 2026-09-19 — Truncador de flujos (`src/capture/pcap_truncator.py`)

> **SUSTITUIDO por** «Decisión: fronteras de conexión tomadas de Zeek y un pcap por ocurrencia de 5-tupla (2026-10-05)» y «Asignación en orden de llegada y cierre de la validación del truncador (2026-10-05)». El truncador ya no usa `FlowManager` ni timeouts propios: las fronteras salen del conn.log de referencia.

Primera y única pieza de código propio del TFG en la nueva orientación: `truncate_pcap(pcap_entrada, pcap_salida, n)` copia un pcap dejando solo los primeros `n` paquetes de cada flujo TCP/UDP, para poder pasar ese pcap truncado por Zeek y medir qué tan pronto se detecta cada ataque.

**Reutiliza `FlowManager` sin modificarlo**, tal como pedía el plan ("se conserva, no se toca todavía"). El reto técnico fue que `FlowManager.process_packet(...)` no devuelve el objeto `Flow` que acaba de tocar, y el truncador necesita saber, paquete a paquete, cuántos lleva ya ese flujo para decidir si lo escribe o lo descarta. Solución sin tocar `FlowManager`: tras llamar a `process_packet(...)`, se busca el `Flow` correspondiente leyendo directamente el diccionario público `flow_manager.flows` con la misma clave/clave-inversa que `FlowManager` ya calcula internamente (duplicar ese cálculo de tupla de 5 elementos es inevitable sin tocar el fichero, pero es solo la construcción de la tupla — toda la lógica real de agrupación, expiración por timeout y barrido periódico sigue viviendo enteramente dentro de `FlowManager`, sin duplicar nada de eso). `Flow.packet_count` ya existía y cuenta paquetes en ambas direcciones, así que sirve directamente como "posición de este paquete dentro de su flujo" sin añadir ningún campo nuevo a `Flow`.

**Decisión de diseño clave: llamar a `process_packet` para TODOS los paquetes del flujo, no solo los que se escriben.** Aunque un paquete vaya a descartarse por superar N, se sigue contando en el `FlowManager` igualmente. Esto tiene dos efectos importantes: (1) el barrido por timeout y la detección de huecos siguen funcionando exactamente igual que en captura completa, con o sin truncado; (2) al final, `flow_manager.close_all_flows()` da la lista de flujos con su `packet_count` **real y total** (no solo el de los paquetes escritos), lo que permite clasificar cada flujo como truncado (`packet_count > n`) o completo (`packet_count <= n`) de una sola pasada, sin necesidad de llevar un contador aparte durante el bucle principal.

**`Ether()/paquete` no hereda el timestamp original.** Se verificó explícitamente antes de escribir el truncador: crear `Ether() / paquete` da como resultado un paquete cuyo atributo `.time` es la hora de creación del objeto `Ether()` (el reloj del sistema en ese instante), no el timestamp del paquete original envuelto. Sin corregirlo, todo el pcap truncado habría salido con timestamps de "cuándo se ejecutó el script" en vez de los timestamps reales de captura — habría roto silenciosamente cualquier cálculo de duración que haga Zeek aguas abajo. `_asegurar_ethernet` reasigna `envuelto.time = paquete.time` explícitamente tras el envoltorio.

**Envolver en `Ether()` solo cuando hace falta, no siempre.** El plan pedía "envuelve en Ether() al escribir", pero los pcaps reales de CICIDS2017 (y cualquier captura real) ya vienen con trama Ethernet. Envolver incondicionalmente los duplicaría (`Ether()/Ether()/IP()/...`), lo cual rompería la relectura — es el mismo problema de linktype único por fichero que ya se documentó el 13/09 al mezclar ARP con TCP/IP en un test. `_asegurar_ethernet` comprueba `Ether in paquete` primero y solo envuelve si hace falta (el caso real, con pcaps de verdad, nunca envuelve; el envoltorio solo se ejerce sobre paquetes sintéticos construidos sin capa Ethernet, como en los propios tests).

**Paquetes fuera de cualquier flujo TCP/UDP (ARP, ICMP...) pasan siempre íntegros.** El truncado solo tiene sentido para flujos definidos por 5-tupla; cualquier otro paquete no pertenece a ningún flujo y se escribe sin tocar, para no perder contexto que Zeek pudiera necesitar y para no introducir sesgo en tráfico ajeno al experimento.

**Escritura incremental de verdad.** Se usa `PcapWriter` como gestor de contexto (`with ... as escritor: escritor.write(paquete)` paquete a paquete), no `wrpcap()` con una lista acumulada — `wrpcap` exige tener todos los paquetes en memoria antes de escribir, inviable para los 8-13 GB de los pcaps de CICIDS2017. Es la misma razón por la que `pcap_reader.py` usa `PcapReader` en vez de `rdpcap` en lectura; aquí se aplica el mismo criterio en escritura.

**Tests (`src/capture/test_pcap_truncator.py`)**, todos con pcaps sintéticos, sin red ni administrador — los 5 casos pedidos, verificados ahora mismo:
1. Flujo de 10 paquetes, N=3 → salen exactamente los 3 primeros por timestamp.
2. Flujo de 2 paquetes, N=5 → pasa entero (2 de 2).
3. Flujo unidireccional → trunca igual que uno bidireccional.
4. Dos flujos entrelazados en el tiempo (paquetes de A y B intercalados por timestamp) con N=2 → cada flujo se trunca de forma independiente (no hay un límite global de paquetes escritos) y el orden temporal de lo que queda coincide exactamente con el del fichero original.
5. **El test más importante, de no distorsión**: N mucho mayor que el flujo más largo, con un paquete ARP mezclado. La salida es paquete a paquete idéntica a la entrada (misma 5-tupla, mismo TTL, mismo timestamp, mismo orden) y el ARP pasa íntegro. Si este test falla, el truncador estaría alterando el tráfico incluso cuando no debería truncar nada, lo que invalidaría cualquier comparación futura entre "conn.log truncado a N" y "conn.log completo".

Todos los tests pasan. Se comprobó además que ni `Flow`, ni `FlowManager`, ni `pcap_reader.py`, ni `FeatureExtractor`, ni `csv_exporter.py` se han modificado en esta tarea (`git status` solo muestra `pcap_truncator.py` y su test como nuevos) — respeta la instrucción explícita del plan de no tocar esas piezas todavía.

## 2026-09-19 — El timeout del truncador tiene que coincidir con el de Zeek, no con el de CICFlowMeter/Argus

> **SUSTITUIDO por** «Decisión: fronteras de conexión tomadas de Zeek y un pcap por ocurrencia de 5-tupla (2026-10-05)». El truncador ya no aplica timeouts; además, el `tcp_inactivity_timeout` de Zeek 9.0 es 5 min, no 5 días («Truncador v2»).

Problema detectado (por el usuario, no por los tests): `FlowManager` traía el timeout de inactividad de 120 s tomado de CICFlowMeter/Argus, pero **Zeek usa timeouts muy distintos** — por defecto, varios días de inactividad para TCP (`tcp_inactivity_timeout`). Si el truncador hubiera seguido usando 120 s por defecto, una conexión TCP real con una pausa de solo un par de minutos se habría visto como **dos flujos** (N paquetes cada uno, 2N en total) mientras que Zeek, al procesar el mismo pcap, la habría visto como **una sola conexión** (2N paquetes reales). El número de flujos — y por tanto el contenido exacto de cada pcap truncado a N — dejaría de corresponder con lo que Zeek reporta en `conn.log`, invalidando la comparación central del experimento (cuántos paquetes hacen falta para detectar cada ataque, medido sobre lo que Zeek ve).

El test 5 (N muy grande) no lo detectaba porque con N muy grande no se trunca nada — el bug solo se manifiesta cuando el timeout parte un flujo en dos *antes* de llegar al límite N, y ningún test anterior tenía un hueco de inactividad en su pcap sintético.

**Cambios en `src/capture/pcap_truncator.py`:**
- `truncate_pcap` gana el parámetro `timeout_seconds`, que se pasa directamente a `FlowManager(timeout_seconds=...)` en vez de dejar que use su propio valor por defecto (120 s, que sigue siendo el correcto para el resto de usos del `FlowManager` — captura en vivo, lectura de pcap sin truncar — no se ha tocado ese default).
- Valor por defecto: `TRUNCATOR_TIMEOUT_SECONDS = 5 * 24 * 3600` (5 días), igual que `tcp_inactivity_timeout` de Zeek. Es un valor deliberadamente alto: el objetivo no es modelar bien cuándo "termina" una conexión (eso ya no es responsabilidad del truncador), sino garantizar que el truncador **nunca separe una conexión que Zeek mantendría unida**. Un timeout demasiado bajo es el error real (parte flujos que Zeek no parte); uno demasiado alto en el peor caso solo hace que un flujo "muerto" siga técnicamente abierto en memoria más tiempo del necesario, lo cual es inofensivo para el truncador (no acumula paquetes, solo un contador por flujo).
- De paso se expuso también `sweep_interval` (mismo patrón que ya tiene `pcap_reader.read_pcap_and_export`): necesario para poder forzar el barrido de expiración en un test con pocos paquetes, ya que `FlowManager` solo revisa el timeout cada `sweep_interval` paquetes (1000 por defecto) y no en cada uno.
- `flujos_totales` en el contador devuelto **ya existía** desde la primera versión del truncador; no hizo falta añadir nada para el punto 2 de esta tarea, solo confirmar que sigue ahí para poder compararlo con el número de líneas de `conn.log`.

**Test nuevo (caso 6 en `test_pcap_truncator.py`):** dos ráfagas de 5 paquetes con la misma 5-tupla, separadas por un hueco de 136 s (> 120 s). Con `timeout_seconds=60` (más bajo que el hueco) salen dos flujos y `2*N` paquetes; con el timeout por defecto (5 días, mayor que el hueco) sale un único flujo y `N` paquetes. Verificado que `TRUNCATOR_TIMEOUT_SECONDS` (5 días) es mayor que el hueco del test, para que la aserción del caso "timeout alto" sea válida por construcción y no por casualidad numérica. Los 6 casos pasan.

**Validación pendiente, y es empírica, no se puede hacer con tests sintéticos.** Ningún test unitario puede demostrar que 5 días es realmente "suficientemente alto" para igualar el comportamiento de Zeek en tráfico real — eso depende de cómo Zeek gestiona timeouts en la práctica (hay más matices: `tcp_attempt_delay`, el manejo de conexiones a medio cerrar, etc., que un valor único de inactividad no captura del todo). La comprobación definitiva, pendiente para cuando haya pcaps reales de CICIDS2017 y Zeek instalado: **procesar el mismo pcap sin truncar con `truncate_pcap(..., n=infinito_practico)` y con Zeek directamente, y comparar el número de flujos que reporta el truncador (`flujos_totales`) contra el número de líneas de `conn.log`.** Si no coinciden, el timeout por defecto del truncador está mal calibrado respecto a Zeek y hay que ajustarlo antes de confiar en ningún resultado del barrido de N.

## 2026-09-19 — Timeout por protocolo e instrumentación de memoria en el truncador

> **SUSTITUIDO por** «Decisión: fronteras de conexión tomadas de Zeek y un pcap por ocurrencia de 5-tupla (2026-10-05)». Ya no hay `FlowManager` por protocolo ni timeouts en el truncador.

Dos cuestiones abiertas por el cambio de timeout anterior, señaladas por el usuario (no por los tests, que no las cubrían).

**1. Timeout por protocolo.** Los 5 días son el `tcp_inactivity_timeout` de Zeek, pero Zeek usa 60 s por defecto para UDP (`udp_inactivity_timeout`) e ICMP. Con un único timeout de 5 días aplicado a todo, dos ráfagas UDP separadas por unos minutos seguirían siendo un solo flujo para el truncador pero dos para Zeek — el segundo le llegaría a Zeek vacío o mutilado. Importa porque el tráfico UDP (sobre todo DNS) es una parte grande de la clase benigna en CICIDS2017.

Se comprobó primero si `FlowManager` admite esto sin tocarlo: **no** — `_expire_inactive_flows` usa un único `self.timeout_seconds` escalar para todos los flujos, sin mirar el protocolo (aunque el protocolo ya forma parte de la clave de 5-tupla). No hizo falta modificarlo: como TCP y UDP nunca comparten clave, **dos instancias independientes de `FlowManager`** (una por protocolo, cada una con su propio `timeout_seconds`) son exactamente equivalentes a un timeout por protocolo, sin ningún riesgo de que un flujo TCP y uno UDP se crucen. Se resolvió enteramente en `pcap_truncator.py`, sin tocar `flow_manager.py`.

- `TIMEOUT_TCP_SECONDS = 5*24*3600` (5 días) y `TIMEOUT_UDP_SECONDS = 60` (60 s), ambos con los valores por defecto de Zeek, y ambos sobreescribibles por parámetro (`timeout_tcp_seconds`, `timeout_udp_seconds`) para los tests.
- **ICMP queda sin tocar**, igual que antes: sigue pasando íntegro (como ARP), sin agruparse en ningún flujo. Agruparlo requeriría una definición de 5-tupla distinta (sin puertos, por tipo/código de ICMP en vez de puertos TCP/UDP), y no había ningún test pidiéndolo. Pendiente de decidir si se trata igual que UDP (60 s) más adelante.
- Test (caso 6 en `test_pcap_truncator.py`): mismo hueco de 120 s entre dos ráfagas de la misma 5-tupla, una vez en UDP y otra en TCP. Con los valores por defecto (sin sobreescribir nada salvo `sweep_interval` para forzar el barrido en un pcap sintético pequeño), UDP sale partido en dos flujos (120s > 60s) y TCP sale como un único flujo (120s ≪ 5 días). Pasa.

**2. Instrumentación de memoria (solo medir, no optimizar).** Con 5 días de timeout, en un pcap de una jornada completa ningún flujo TCP expira nunca durante el procesamiento — el diccionario de flujos abiertos de `FlowManager` crece monótonamente hasta el final del fichero. No hay medición todavía de si eso cabe en memoria con los pcaps reales de CICIDS2017 (el de Friday son 8,3 GB).

- El contador que devuelve `truncate_pcap` gana `max_flujos_simultaneos`: el pico de `len(flujos abiertos)` (sumando los dos `FlowManager`, TCP y UDP) alcanzado en cualquier momento del procesamiento. Se mide en cada paquete de flujo procesado (dos `len()` y una suma, coste despreciable frente a la E/S de un pcap de varios GB) — no se ha cambiado nada del comportamiento del truncador, solo se observa.
- **Riesgo identificado, pendiente de medir con datos reales**: no se sabe todavía si `max_flujos_simultaneos` en un pcap de 8-13 GB se mantiene en un número manejable de objetos `Flow` en memoria o si crece lo bastante como para ser un problema. Cada objeto `Flow` es pequeño (una docena de escalares), así que el límite práctico probablemente esté en el número de flujos concurrentes distintos, no en su tamaño individual — pero eso hay que comprobarlo, no darlo por supuesto.
- **Mitigación prevista si hiciera falta** (no implementada todavía, ver `max_flujos_simultaneos` primero con datos reales antes de decidir): dejar de guardar el objeto `Flow` completo para los flujos que ya han superado los N paquetes que interesan — una vez que `packet_count > n`, el truncador ya no necesita nada de ese flujo salvo saber que sigue "vivo" para poder seguir contando sus paquetes (para las estadísticas de `flujos_truncados`) y para poder decidir, cuando llegue el siguiente paquete, si pertenece a este flujo o a uno nuevo tras un hueco largo. Bastaría con sustituir el `Flow` completo por un registro mínimo (última actividad + contador), liberando el resto del estado en cuanto deja de hacer falta.

## 2026-09-28 — Etiquetado de conexiones Zeek para el DDoS (LOIC) de CICIDS2017

`src/labeling/label_conn.py`. Es la metodología de etiquetado del TFG, así que el criterio queda escrito aquí con su justificación.

### Entrada

`data/zeek/ddos_ventana_conn.log`: `conn.log` de Zeek 9.0.0 sobre una ventana del pcap de Friday-Afternoon-DDoS. 118.337 conexiones, de 15:50:00 a 16:24:56 hora local del CIC — cubre entera la ventana de ataque documentada (15:56–16:16) más ~6 min antes y ~9 min después.

`read_conn_log` lee el formato TSV de Zeek tomando los nombres de columna de la línea `#fields`, y el separador y el valor de campo vacío de `#separator` y `#unset_field` en vez de darlos por supuestos (defensivo y barato: si el log viniera con otra configuración, el parser no lo interpretaría mal en silencio). El valor de campo vacío (`-`) se convierte en `NaN`. También descarta la línea `#close` del final, que cae fuera del bloque de cabecera y de otro modo entraría como una fila de datos.

### Criterio de etiquetado

Tres etiquetas, con **comparación exacta de campos** (nunca búsqueda de subcadenas):

- **`DDoS`**: `id.orig_h == 172.16.0.1` Y `id.resp_h == 192.168.10.50` Y `id.resp_p == 80` Y `ts` dentro de [1499453760, 1499454960] (ambos extremos incluidos) Y `orig_bytes > 0`.
- **`EXCLUIDO`**: cumple todo lo anterior salvo `orig_bytes > 0`. No se cuenta ni como ataque ni como benigna.
- **`BENIGN`**: todo lo demás.

La ventana en epoch corresponde a 2017-07-07 18:56:00–19:16:00 UTC, que es 15:56–16:16 en hora local del CIC (UTC−3), el intervalo que el CIC documenta para el DDoS con LOIC. Verificado convirtiendo los propios valores en la salida del script, no asumido.

Por qué la comparación tiene que ser exacta y no por subcadena: `172.16.0.1` es subcadena de `172.16.0.10`, `172.16.0.11`, etc. Un `str.contains` etiquetaría como atacante a máquinas distintas. Hay un test específico para esto (una conexión desde `172.16.0.10` que debe salir `BENIGN`).

Por qué existe `EXCLUIDO` en vez de etiquetar esas conexiones como ataque: Engelen, Rimmer y Joosen (WTMC 2021) documentaron que el etiquetado original de CICIDS2017 marcaba como ataque conexiones sin transferencia de datos — intentos de conexión indistinguibles de un error de red. Incluirlas como ataque enseña al modelo a detectar "intento de conexión fallido", no el ataque. Excluirlas en lugar de pasarlas a benignas evita el error simétrico: si son intentos del atacante, tampoco son tráfico benigno legítimo.

### Resultado sobre el log real

| Etiqueta | Conexiones | % |
|---|---|---|
| DDoS | 94.614 | 79,95% |
| BENIGN | 23.723 | 20,05% |
| EXCLUIDO | 0 | 0% |

### Dos hallazgos que hay que tener en cuenta

**1. `EXCLUIDO` sale 0, y está verificado que no es un bug del criterio.** De las 94.614 conexiones que encajan con el patrón del ataque dentro de la ventana, **todas** tienen `orig_bytes > 0` (ninguna a 0, ninguna vacía) y **todas** tienen `conn_state = RSTO`. La cláusula de verificación es correcta pero no se activa en este fichero. La explicación encaja con lo previsto en el plan: el problema que documentaron Engelen et al. era de **CICFlowMeter** y del etiquetado original del CIC, no de los pcaps; Zeek reconstruye las conexiones correctamente y esos artefactos no aparecen. Es evidencia a favor de la decisión de trabajar desde los pcaps con Zeek, y conviene decirlo así en la memoria: la salvaguarda se mantiene aunque aquí no corte nada, porque sí va a importar en SSH-Patator y PortScan, donde los intentos sin carga útil son lo normal.

**2. Riesgo serio para el barrido de N: la cláusula `orig_bytes > 0` no se puede aplicar sobre los logs truncados.** En un pcap truncado a N=1 o N=2, una conexión TCP se corta antes de que haya carga útil (un SYN suelto no transporta datos), así que `orig_bytes` valdrá 0 en casi todas las conexiones de ataque. Si el etiquetado se recalculase sobre cada `conn.log` truncado, casi todo el ataque pasaría a `EXCLUIDO` en los N bajos y el experimento quedaría vacío justo en la zona que más interesa medir. **Decisión a aplicar cuando se monte el barrido:** las etiquetas se calculan una sola vez sobre el `conn.log` del pcap **sin truncar**, y se propagan a las versiones truncadas emparejando por 5-tupla + ventana temporal (el `uid` de Zeek no sirve: se regenera en cada ejecución). Queda anotado aquí porque es fácil de pasar por alto y rompería los resultados en silencio.

**3. 1.069 conexiones de ataque quedan fuera de la ventana** (resuelto más abajo, en la entrada del 28/09 sobre la opción (b)). Tal como quedó el primer criterio, estaban etiquetadas como `BENIGN`. De las 95.708 conexiones con origen `172.16.0.1`, 1.094 caen fuera de la ventana temporal: 1.069 son `172.16.0.1 → 192.168.10.50:80` entre las 16:16:00 y las 16:24:40 (justo después del final documentado), y las otras 25 van a cinco máquinas distintas al puerto 1 (5 cada una, probablemente artefacto de sondeo, despreciables). Esas 1.069 son **indistinguibles** de las 94.614 etiquetadas como ataque: mismo origen, mismo destino, mismo puerto, `service = http`, `orig_bytes > 0` y `conn_state = RSTO` en todas. Lo más probable es que el ataque siguiera después de las 16:16 y que la hora de fin documentada por el CIC esté redondeada. [CORREGIDO 03/11: el ataque termina a las 16:16:10,6; 16:24:56 es el final del pcap ddos_ventana. Ver entrada del 03/11]

Es el peor tipo de ruido de etiqueta: son ~4,5% de la clase benigna y le enseñan al modelo que tráfico de ataque es benigno. **Decisión pendiente de tomar** (no se ha cambiado nada por ahora, el script usa la ventana documentada tal cual): (a) extender la ventana hasta el final del tráfico del atacante, (b) marcarlas `EXCLUIDO` para sacarlas del entrenamiento sin afirmar que son ataque, o (c) dejarlas como están y documentar la limitación. La opción (b) es la más conservadora y la más coherente con el criterio que ya se usa para las conexiones sin datos: no afirmar de más, pero tampoco contaminar la clase benigna.

### Tests

`src/labeling/test_label_conn.py`, sobre un `conn.log` sintético de 7 filas escrito a mano con la misma cabecera que Zeek 9.0.0: conexión de ataque, atacante fuera de ventana, patrón de ataque con `orig_bytes = 0`, tráfico benigno normal, patrón de ataque con `orig_bytes = "-"`, IP que contiene la del atacante como subcadena (`172.16.0.10`), y atacante a otro puerto. Comprueba además que el parser descarta cabecera y `#close`, que `-` se convierte en `NaN`, y que `label_ddos` no modifica el DataFrame de entrada. Pasan.

## 2026-09-28 — Decisión sobre el tráfico de ataque fuera de la ventana oficial (opción b)

### Hallazgo: el ataque continúa 8 minutos más allá del fin documentado por el CIC [CORREGIDO 03/11: el ataque termina a las 16:16:10,6; 16:24:56 es el final del pcap ddos_ventana. Ver entrada del 03/11]

El CIC documenta el DDoS con LOIC del viernes por la tarde de 15:56 a 16:16 (hora local, UTC−3). En el `conn.log` de Zeek, el tráfico con el patrón exacto del ataque (`172.16.0.1 → 192.168.10.50:80`) **no se detiene a las 16:16: sigue hasta las 16:24:40**, 8 minutos después. Son 1.069 conexiones, e **indistinguibles** de las 94.614 que sí caen dentro de la ventana: mismo origen, mismo destino, mismo puerto, `service = http`, `orig_bytes > 0` y `conn_state = RSTO` en todas ellas. La explicación más probable es que la hora de fin documentada esté redondeada y el ataque siguiera un rato más. [CORREGIDO 03/11: el ataque termina a las 16:16:10,6; 16:24:56 es el final del pcap ddos_ventana. Ver entrada del 03/11]

Es un hallazgo a reportar en la memoria: el etiquetado por ventana temporal de CICIDS2017 no cierra exactamente donde dice la documentación, lo cual es exactamente el tipo de imprecisión que Engelen et al. (2021) critican del etiquetado original.

### Decisión tomada: opción (b), marcarlas `EXCLUIDO`

Se descartaron las otras dos alternativas y por qué:
- **Extender la ventana** hasta las 16:24:40 daría ~1.069 conexiones de ataque más, pero obligaría a apartarse de la ventana oficial del CIC, que es **la citable**. Cualquier número del TFG basado en una ventana propia sería más difícil de defender y de comparar con otros trabajos. [CORREGIDO 03/11: el ataque termina a las 16:16:10,6; 16:24:56 es el final del pcap ddos_ventana. Ver entrada del 03/11]
- **Dejarlas `BENIGN`** metería 1.069 conexiones de ataque en la clase benigna (~4,5% de ella): ruido de etiqueta del peor tipo, porque le enseña al modelo que tráfico de ataque es tráfico normal.
- **`EXCLUIDO`** (elegida): no se afirma que sean ataque —no se toca la ventana oficial— pero tampoco se contamina la clase benigna. Es además coherente con el criterio que ya se aplicaba a las conexiones sin datos transferidos: cuando no se puede afirmar la etiqueta con la ventana oficial, la conexión se aparta en lugar de forzarla a un lado.

Implementación: `label_ddos` separa ahora el **patrón del ataque** (IP origen + IP destino + puerto destino, sin tiempo) de la **ventana temporal**. Todo lo que encaja con el patrón queda `EXCLUIDO` por defecto, y solo el subconjunto que además está dentro de la ventana y transfirió datos pasa a `DDoS`. Así los dos motivos de exclusión (sin datos dentro de ventana / patrón de ataque fuera de ventana) caen del mismo criterio, y el `main` los desglosa por separado para que se vean en la salida.

### Recuentos nuevos sobre el log real

| Etiqueta | Conexiones | % | Antes |
|---|---|---|---|
| DDoS | 94.614 | 79,95% | 94.614 |
| BENIGN | 22.654 | 19,14% | 23.723 |
| EXCLUIDO | 1.069 | 0,90% | 0 |

Desglose de las exclusiones: 0 por estar en ventana sin datos transferidos, 1.069 por patrón de ataque fuera de la ventana. La clase de ataque no cambia (sigue en 94.614): la decisión solo saca ruido de la clase benigna, no añade ni quita ataque.

### Las 25 conexiones restantes del atacante: mensajes de error ICMP

De las 95.708 conexiones con origen `172.16.0.1`, 94.614 son ataque y 1.069 quedan excluidas; las **25** que faltaban para cuadrar (95.708 = 94.614 + 1.069 + 25) son **ICMP, no TCP**. Lo que a primera vista parecía "puerto 1" no es un puerto: en ICMP, Zeek guarda el **tipo** en `id.orig_p` y el **código** en `id.resp_p`, así que las 25 son **tipo 3, código 1 = Destination Host Unreachable**.

Van de `172.16.0.1` a cinco máquinas internas (`192.168.10.5`, `.8`, `.9`, `.14`, `.15`), **ninguna a la víctima** `192.168.10.50`, todas sin respuesta (`resp_pkts = 0`, `conn_state = OTH`), y todas entre las 16:16:27 y las 16:24:40 — el mismo tramo posterior a la ventana. Son mensajes de error de red emitidos por el gateway del atacante, muy probablemente efecto colateral de la saturación del propio DDoS, no carga del ataque.

**Decisión: se dejan como `BENIGN`.** No encajan en el patrón del ataque (que exige `id.resp_p == 80` sobre TCP), no van dirigidas a la víctima, y son 25 de 22.654 benignas (0,1%): despreciables. Tampoco las toca el truncador, que no agrupa ICMP en flujos (pasan íntegras), así que el tratamiento es coherente de punta a punta del pipeline.

### Test añadido

`test_label_conn.py` pasa a 8 filas sintéticas y cubre los dos lados de la frontera temporal: patrón de ataque **antes** de la ventana y patrón de ataque **después** del fin documentado (este último replica el caso real de las 16:16–16:24:40, con `conn_state = RSTO` como en los datos). Ambos deben salir `EXCLUIDO`. Recuento esperado del log sintético: 1 `DDoS`, 4 `EXCLUIDO`, 3 `BENIGN`. Pasa. [CORREGIDO 03/11: el ataque termina a las 16:16:10,6; 16:24:56 es el final del pcap ddos_ventana. Ver entrada del 03/11]

## Exportación a ARFF para Weka

`src/ml/weka_schema.py` es la **única fuente de dominios** de todos los ARFF del barrido: las declaraciones `@attribute` salen de ahí, nunca de los datos, para que todos los ficheros tengan cabeceras idénticas y sean comparables en Weka. `DOMINIO_SERVICE` se escribe a mano (valores presentes en `ddos_ventana_labeled.csv` con las comas cambiadas por `_`, en orden alfabético, más `none` y `other`).

> **SUSTITUIDO (origen de `DOMINIO_SERVICE`) por** «Referencia J48 con los dos CSV (2026-10-05)»: el dominio se recalcula sobre la unión de `ddos_ventana_labeled.csv` y `benigno_1130_1330_labeled.csv` (valor nuevo: `gssapi_krb_smb`). El resto de este apartado sigue vigente.

`escribir_arff` (en `src/ml/prepare_weka.py`) descarta `EXCLUIDO` y selecciona por lista blanca `proto`, `service`, `conn_state`, siete numéricos y la clase. Los NaN numéricos pasan a 0, y en `service` el NaN pasa a `none` y lo desconocido a `other`. Si `proto`, `conn_state` o la etiqueta tienen un valor fuera de dominio, lanza un error en vez de corregirlo en silencio. Resultado en `data/weka/ddos_full.arff`: 117.268 instancias (94.614 `DDoS`, 22.654 `BENIGN`), 0 valores de `service` cambiados a `other`.

## Primer J48 sobre el DDoS con flujo completo

> **SUSTITUIDO por** «Referencia J48 con los dos CSV (2026-10-05)», que usa los dos bloques de tráfico y el etiquetado ampliado. Siguen vigentes las columnas excluidas y sus motivos, el tratamiento de NaN y las notas sobre Weka (`-i`, código de salida, locale).

> **Prueba de la cadena, no referencia definitiva.** Este resultado solo demuestra que CSV → ARFF → Weka funciona de punta a punta. Se repetirá cuando se añada el tráfico benigno de otras horas y, si procede, `ampli_conn.zeek`.

### Columnas usadas

`proto`, `service`, `conn_state`, `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes` y la clase (`class`, desde `label`). La selección es por lista blanca en `escribir_arff`.

### Columnas excluidas y motivo

| Columna | Motivo |
|---|---|
| `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p` | Identifican la conexión y el escenario concreto (instante, IPs y puertos), no el comportamiento del tráfico. |
| `history` | 526 valores distintos: nominal demasiado disperso para declararlo como dominio fijo. |
| `local_orig`, `local_resp` | Se derivan de las IPs (red local o no), así que heredan el mismo problema que las direcciones. |
| `tunnel_parents` | Vacía: NaN en las 118.337 filas. |
| `missed_bytes` | Mide pérdidas de la captura, no una propiedad del tráfico. |
| `ip_proto` (columna 23, fuera de las 21 del `conn.log` estándar más `label`) | Redundante con `proto`: sus valores 6/17/1 se corresponden exactamente con tcp/udp/icmp (102.381 / 15.930 / 26 filas). |

### Tratamiento de NaN

- Numéricos: NaN → 0 (91 filas BENIGN en `duration`, `orig_bytes` y `resp_bytes`).
- `service`: NaN → `none` (1.692 filas), las comas pasan a `_` y lo que queda fuera de `DOMINIO_SERVICE` pasa a `other` (0 filas).
- `proto`, `conn_state` y la etiqueta no se corrigen: un valor fuera de dominio lanza un error.

### Comando de Weka (3.8.6, Corretto 17)

```
java -Xmx4g -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.classifiers.trees.J48 -t data\weka\ddos_full.arff -x 10 -s 1 -v -C 0.25 -M 2
```

La salida se guarda en `results/ddos_full_j48_s1.txt` (UTF-8, con `| Out-File -Encoding utf8`).

**Comando definitivo, con locale fijado:**

```
java -Duser.language=en -Duser.country=US -Xmx4g -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.classifiers.trees.J48 -t data\weka\ddos_full.arff -x 10 -s 1 -v -C 0.25 -M 2
```

Sin esas opciones, Weka usa el locale del sistema (español) y escribe los números con coma decimal (`1,000`). Eso es ambiguo al parsear, porque se puede leer como separador de miles. Con `en-US` sale `1.000`. Comparando las dos ejecuciones (sin contar las líneas de tiempo), la única diferencia es el separador decimal: los resultados son idénticos.

En PowerShell 5.1, las opciones `-D` deben ir entre comillas (`"-Duser.language=en" "-Duser.country=US"`). Si no, PowerShell parte el argumento por el punto, Java no arranca y el fichero de salida queda vacío. Java recibe exactamente el mismo argumento que en el comando de arriba.

- **En Weka 3.8.6 no existe la opción `-i`.** Con ella, Weka rechaza la ejecución (`Illegal options: -i`). Las estadísticas por clase salen por defecto, y la ayuda solo ofrece `-do-not-output-per-class-statistics` para desactivarlas.
- **Weka devuelve código de salida 0 aunque falle.** Por eso los resultados se validan por el contenido del fichero: debe contener `Stratified cross-validation`, `Detailed Accuracy By Class` y `Confusion Matrix`, y no contener `Weka exception`.
- Con Java 17, Weka imprime por stderr una `InaccessibleObjectException` al cargar el gestor de paquetes (`WekaPackageClassLoaderManager`). No afecta a la ejecución ni aparece en el fichero de resultados.

### Resultados (validación cruzada estratificada de 10 particiones, semilla 1)

- Instancias: 117.268. Aciertos: 100 %.
- DDoS: precision 1,000, recall 1,000, F-Measure 1,000.
- Matriz de confusión:

  ```
       a     b   <-- classified as
   22654     0 |     a = BENIGN
       0 94614 |     b = DDoS
  ```

- Árbol: raíz `resp_bytes` (≤ 11594 → BENIGN; si no, `orig_bytes` ≤ 136 → DDoS, > 136 → BENIGN). 3 hojas, tamaño 5.

La separación es perfecta con dos umbrales de bytes, sin usar `conn_state`, y supera el F-Measure de 0,9995 de la regla `conn_state = RSTO → DDoS`. Un resultado tan limpio indica que el problema, con el tráfico benigno actual, es trivial. Esto refuerza que no sirve como referencia hasta ampliar la parte benigna.

### Interpretación del árbol

- `resp_bytes > 11594` corresponde a los 11.595 bytes de respuesta del servidor víctima. Es una propiedad de la **víctima**, no del atacante.
- `orig_bytes <= 136` corresponde a la petición de 20 bytes de LOIC. Es el **comportamiento del atacante**.
- Un árbol de 3 hojas no puede memorizar 117.268 instancias, así que la separación es real y no un sobreajuste.

### Hipótesis registrada antes del barrido de N (2026-09-29)

- **N ≤ 2-3:** solo hay handshake, así que se espera un F1 bajo.
- **N ≈ 3-4:** aparece el primer paquete de datos del cliente (`orig_bytes = 20`), y con él la primera separación esperada.
- **`resp_bytes` completo necesita casi todo el flujo:** la raíz del árbol actual no estará disponible con N pequeños.
- **Hipótesis:** N* ≈ 4, sostenido por `orig_bytes`.
- **Riesgo:** el tráfico benigno de otras horas puede contener peticiones pequeñas con respuestas grandes, lo que generaría falsos positivos.

## Etiquetado ampliado: el Bot ARES fuera de su ventana

### Hallazgo

El CIC documenta el Bot ARES el viernes de 10:02 a 11:02 (hora local). Sus cinco víctimas (`192.168.10.5`, `.8`, `.9`, `.14`, `.15`) **siguen intentando conectar con el servidor de control `205.174.165.73:8080` muchas horas después**. Todos los intentos son TCP y fallan:

| Log | Intentos del Bot | Estado | Rango (hora local) |
|---|---|---|---|
| `benigno_1130_1330` | 1.506 | 1.506 `REJ` | 11:30:10 – 13:29:53 |
| `ddos_ventana` | 383 | 317 `REJ` + 66 `S0` | 15:51:09 – 16:24:54 |

Por víctima: `.8` y `.15` reintentan el doble que las otras tres (429 frente a 216 en el bloque benigno; 109 frente a 55 en el recorte del DDoS). Con el etiquetado anterior, todos estos intentos quedaban como `BENIGN` y contaminaban la clase benigna con tráfico de un ataque.

En el recorte del DDoS hay además **7 conexiones con `205.174.165.x` que no salen de las víctimas del Bot**: `192.168.10.25` → `205.174.165.68:80`, TCP, todas `S0` (sin respuesta), entre 15:58:14 y 15:59:32, desde dos puertos de origen (53627 y 53629, con reintentos). También se excluyen: cualquier conexión con la red del atacante es sospechosa y no puede contar como benigna.

### Corrección de la hipótesis de las 25 ICMP

La entrada anterior atribuía las 25 ICMP `172.16.0.1` → máquinas internas (tipo 3, código 1, Destination Host Unreachable) a un efecto colateral del DDoS, y las dejaba como `BENIGN`. **La hipótesis era errónea.** Sus destinos son exactamente las cinco víctimas del Bot, y coinciden en el tiempo con sus reintentos hacia `205.174.165.73`. Son los avisos del gateway a las víctimas del Bot de que su servidor de control no es alcanzable. Pasan a `EXCLUIDO` con motivo `bot_icmp`.

### Reglas nuevas (`label_ddos`, la primera que se cumple decide)

1. Algún extremo en `205.174.165.0/24` → `EXCLUIDO` / `red_atacante`.
2. ICMP de `172.16.0.1` a una víctima del Bot → `EXCLUIDO` / `bot_icmp`.
3. Patrón DDoS (`172.16.0.1` → `192.168.10.50`, **TCP**, puerto 80):
   - en ventana (1499453760–1499454960, cerrada) y `orig_bytes > 0` → `DDoS`;
   - en ventana sin datos → `EXCLUIDO` / `sin_datos`;
   - fuera de la ventana, a menos de 1800 s de un extremo (estricto: a 1800 s justos ya no) → `EXCLUIDO` / `contiguo`;
   - más lejos → `BENIGN`.
4. Resto → `BENIGN`.

El CSV etiquetado gana una columna `motivo` (vacía salvo en `EXCLUIDO`). `escribir_arff` selecciona columnas por lista blanca, así que no la ve. `test_label_conn.py` cubre 20 casos: cada regla, el `/24` exacto (`205.174.166.x` no cuenta), ICMP a una máquina que no es del Bot, el patrón DDoS sobre UDP, el borde de los 1800 s por ambos lados (1799,999999 s → `contiguo`; 1800 s → `BENIGN`) y el fin exacto de la ventana (→ `DDoS`).

### Recuentos

| Log | Total | DDoS | BENIGN | EXCLUIDO | contiguo | red_atacante | bot_icmp |
|---|---|---|---|---|---|---|---|
| `ddos_ventana` | 118.337 | 94.614 | 22.239 | 1.484 | 1.069 | 390 | 25 |
| `benigno_1130_1330` | 39.030 | 0 | 37.524 | 1.506 | 0 | 1.506 | 0 |
| Suma | 157.367 | 94.614 | 59.763 | 2.990 | 1.069 | 1.896 | 25 |

La clase de ataque no cambia (94.614). La benigna del recorte del DDoS baja de 22.654 a 22.239 (−415 = 383 del Bot + 7 hacia `205.174.165.68` + 25 ICMP). Por tanto, `data/weka/ddos_full.arff` y el J48 de la entrada anterior se hicieron con el etiquetado viejo.

### Las 11 conexiones web legítimas del bloque benigno

En `benigno_1130_1330` hay **11 conexiones `172.16.0.1` → `192.168.10.50:80`/TCP**, entre 11:47:47 y 13:06:00, más de dos horas antes del DDoS. Todas terminan en `SF` (cierre normal), y 4 de ellas no llevan datos. Las que sí los llevan tienen peticiones de 703 a 1.396 bytes y respuestas de 1.412 a 11.670 bytes, sin nada parecido a la ráfaga de LOIC. `172.16.0.1` es el gateway/NAT por el que entra el tráfico externo, así que estas conexiones son visitas web normales al servidor desde fuera. Siguen como `BENIGN`.

### Por qué el margen de 30 minutos va por la hora y no por el contenido

El tráfico de ataque que sigue después del fin documentado (hasta las 16:24:40) es indistinguible por contenido del etiquetado como DDoS: mismo origen, destino, puerto, tamaños y `conn_state`. Una regla basada en el contenido (por ejemplo, "petición de 20 bytes") usaría como criterio de etiquetado justo las características que el modelo debe aprender, y el resultado sería circular. El único criterio independiente del tráfico es el tiempo. El margen de 30 minutos cubre de sobra los 8 minutos observados de cola del ataque. Todo lo que queda a más de 30 minutos (como estas 11 conexiones, a más de dos horas) se considera tráfico web legítimo desde el exterior. [CORREGIDO 03/11: el ataque termina a las 16:16:10,6; 16:24:56 es el final del pcap ddos_ventana. Ver entrada del 03/11]

## Validación empírica del truncador (n = 100.000)

Compromiso de la propuesta: "comprobar que trabajar con información parcial no altera la reconstrucción de los flujos". Script: `src/validation/validate_truncator.py` (se ejecuta con `python -m src.validation.validate_truncator`). Informe: `results/validacion_truncador.txt`.

**Procedimiento.** Se trunca `ddos_ventana.pcap` con n = 100.000 (mayor que cualquier flujo), así que la salida debería ser el pcap original. El original y el truncado se pasan por Zeek 9.0.0 en WSL (`~/val_orig`, `~/val_nmax`), y los conn.log se emparejan por 5-tupla + `ts`. Notas del entorno:

- La distro WSL por defecto es `docker-desktop`, que no tiene bash, así que se usa `wsl -d Ubuntu`.
- `zeek` solo entra en el PATH desde `~/.bashrc`, que `bash -lc` no aplica, así que se llama como `/opt/zeek/bin/zeek`.

**Contadores del truncador:** 1.615.315 paquetes leídos y 1.615.315 escritos, 67.507 flujos, 0 truncados, 52.974 flujos simultáneos como máximo, 1.580 s (26 min).

**Comparación de conn.log.** Resultado: **no son idénticos.**

- Hay 118.337 conexiones en cada lado. Se emparejan todas, no falta ninguna en ninguno de los dos lados y no hay claves repetidas.
- `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts` y `conn_state` coinciden en todas.
- `history` difiere en 33 conexiones y `missed_bytes` en 37 (las 33 anteriores más 4). Todas son LDAP (389 y 3268) contra `192.168.10.3`. En el truncado aparecen huecos (`g`/`G` en `history`), y `missed_bytes` suma 30.773 frente a 6.473 en el original. Así, el pcap reescrito con scapy pierde bytes en algunos paquetes LDAP. La causa no está investigada.

**Flujos del truncador frente a conexiones de Zeek. Resultado: no coinciden.** El truncador cuenta 67.507 flujos, y el conn.log original tiene 118.311 conexiones TCP+UDP. La causa es la reutilización de la 5-tupla:

- En el conn.log hay 65.467 5-tuplas distintas (sin dirección).
- 18.090 de ellas aparecen en más de una conexión de Zeek (70.934 conexiones en total).
- Zeek abre una conexión nueva cuando una TCP termina y la 5-tupla se reutiliza. El truncador acumula paquetes por 5-tupla con un timeout TCP de 5 días, así que todas esas conexiones forman un solo flujo.
- Consecuencia: con n pequeño, la segunda y siguientes conexiones de una 5-tupla reutilizada no reciben ningún paquete y desaparecen del conn.log truncado. La validación con n = 100.000 no lo detecta porque no corta nada.

**Otra observación (fuera del conn.log).** El pcap original es pcapng y contiene tramas 802.3 (`Dot3`), 125 entre los primeros 200.000 paquetes. `_asegurar_ethernet` solo comprueba `Ether` y les antepone otra cabecera `Ether()` con MAC de broadcast. No son IP, así que no afectan al conn.log.

**Decisión:** no se genera todavía el pcap con n = 4. Primero hay que decidir cómo se definen los flujos del truncador (separar por cierre TCP, como Zeek) y explicar la pérdida de bytes LDAP. El truncador no se ha modificado.

## Truncador v2: copia byte a byte y cierre TCP como Zeek

> **SUSTITUIDO por** «Decisión: fronteras de conexión tomadas de Zeek y un pcap por ocurrencia de 5-tupla (2026-10-05)». Sigue vigente la copia byte a byte con `RawPcapReader`/`RawPcapWriter` y la confirmación de la pérdida LDAP; el cierre TCP por FIN/RST y los timeouts dejan de usarse.

### Cambios en `src/capture/pcap_truncator.py`

- **Copia byte a byte.** Lee con `RawPcapReader` y escribe con `RawPcapWriter` los bytes originales, con el timestamp y el `wirelen` originales. La 5-tupla y los flags TCP se leen a mano de los bytes (Ethernet, VLAN, IPv4 e IPv6 sin cabeceras de extensión); el paquete nunca se reconstruye. Desaparecen `_asegurar_ethernet` y la reasignación de `.time`. La salida es un pcap clásico con el mismo linktype (Ethernet) y la misma resolución (µs). Con cualquier otro linktype, o con más de una interfaz, lanza un error.
- **Hipótesis de la pérdida LDAP confirmada.** De los 3.519 paquetes LDAP con carga de `ddos_ventana.pcap`, Scapy reconstruye 217 con bytes distintos (por ejemplo, 3.135 bytes pasan a 2.950). Su disector LDAP reescribe la carga a partir de las capas interpretadas.
- **Flujo = conexión de Zeek.** Una conexión TCP queda cerrada al ver un RST o un FIN en cada sentido. Tras el cierre, un SYN sin ACK abre un flujo nuevo, y cualquier paquete posterior a 5 s también. Valores comprobados en `share/zeek/base/init-bare.zeek` de Zeek 9.0: `tcp_close_delay = 5 secs` y `tcp_reset_delay = 5 secs`.
- **Corrección del timeout TCP.** El truncador usaba 5 días como `tcp_inactivity_timeout` de Zeek, pero el valor real en Zeek 9.0 es **5 min**. Pasa a 5 min (UDP sigue en 1 min, que era correcto).
- **`FlowManager` se deja intacto.** El truncador deja de usarlo: lleva un diccionario propio con el estado de cierre, que `FlowManager` no tiene. Cada 1.000 paquetes olvida los flujos que ya no pueden recibir más paquetes. Eso solo acota la memoria y no cambia ninguna decisión.
- **Tests (`test_pcap_truncator.py`, 12 casos, pasan).**
  - Cierre con FIN y SYN nuevo a los 2 s y a los 16 s: dos flujos en ambos casos.
  - Cierre con RST y SYN a 1 s y a 7 s: dos flujos.
  - Paquete que no es SYN 4 s después del cierre: mismo flujo; a los 5,5 s: flujo nuevo.
  - FIN en un solo sentido: no cierra.
  - Copia byte a byte con timestamps al microsegundo y una trama 802.3.
- **Velocidad.** Truncar `ddos_ventana.pcap` pasa de 1.580 s a unos 15–30 s.

### Validación (`results/validacion_truncador.txt`)

Zeek sobre el original: 198 s, 118.337 conexiones.

**a) n = 100.000 (truncador 31,5 s, Zeek 82,4 s): cero discrepancias.** Las 118.337 conexiones se emparejan y coinciden en **todos** los campos salvo `uid` (aleatorio en cada ejecución de Zeek), incluidos `history` y `missed_bytes`.

**b) Flujos frente a conexiones TCP+UDP:** 118.071 flujos frente a 118.311 conexiones (−240). Antes eran 67.507.

**c) n pequeño: no pasa.**

| n | Truncador | Zeek | Faltan | Sobran | Paquetes ≠ min(n, orig.) | Discrepancias |
|---|---|---|---|---|---|---|
| 1 | 15,5 s | 5,7 s | 458 (303 tcp, 155 udp) | 0 | 109 | 567 |
| 2 | 13,9 s | 9,8 s | 638 (482 tcp, 156 udp) | 388 tcp | 472 | 1.498 |
| 4 | 15,3 s | 20,8 s | 445 (432 tcp, 13 udp) | 388 tcp | 480 | 1.313 |

**Todas las discrepancias caen en 5-tuplas con más de una conexión en el original** (314, 629 y 458 5-tuplas para n = 1, 2 y 4; en todas hay reutilización). Son dos mecanismos:

1. **Riesgo contrario (previsto): al truncar desaparecen los FIN/RST.**
   - Ejemplo del Bot: `192.168.10.8:9494` → `205.174.165.73:8080` hace SYN → RST, SYN → RST... El original tiene una conexión `Sr` (1+1 paquetes) por intento. Con n = 1 solo queda cada SYN, Zeek no ve ningún RST y fusiona los SYN en una conexión (3+0 paquetes).
   - Ejemplo del DDoS: puertos de `172.16.0.1` reutilizados unos 80 s después. La primera conexión pierde su RST, y Zeek añade a ella el primer paquete de la segunda o parte la segunda en otro punto (conexión que "sobra" con `ts` desplazado 6 µs).
   - El truncador separa bien los flujos, pero Zeek, sin los paquetes de cierre, no puede reproducir la separación del original.
2. **Temporizadores de Zeek por analizador (no previsto).** DNS sobre UDP: `192.168.10.3:61163` → `192.168.10.1:53` tiene tres conexiones separadas por 36 s y 161 s. Zeek las separa aunque `udp_inactivity_timeout` es 60 s, porque `dns_session_timeout = 10 sec`. También existe `netbios_ssn_session_timeout = 15 sec`, y hay un caso afectado en el puerto 139. El truncador solo aplica los timeouts genéricos por protocolo.

**Resultado:** no se guarda `ddos_ventana_n4_conn.log`. Queda pendiente decidir cómo tratar las 5-tuplas reutilizadas.

## Artefacto de referencia: conn.log de Zeek sobre los pcaps completos (2026-10-05)

El conn.log de Zeek sobre cada pcap completo pasa a ser **la base del etiquetado y del truncado**. Son los dos ficheros que lee `label_conn.py` para generar los CSV etiquetados, y su número de conexiones coincide con el de esos CSV. Son copias byte a byte de los generados en WSL (`~/zeek_ddos_C/conn.log` y `~/zeek_benigno/conn.log`, mismo SHA-256).

| | `ddos_ventana` | `benigno_1130_1330` |
|---|---|---|
| conn.log | `data/zeek/ddos_ventana_conn.log` | `data/zeek/benigno_1130_1330_conn.log` |
| SHA-256 del conn.log | `b1af1d2f9c0e3668c77f71a65cac8c069d5717fe514beb786daa2c851747f583` | `5f9d1efa85b88a7594d8e62a5b0acb2baaad62ba59aabbf8a6183cb42a208afe` |
| pcap de entrada | `data/pcaps/ddos_ventana.pcap` | `data/pcaps/benigno_1130_1330.pcap` |
| SHA-256 del pcap | `0fb4e4de185cc212991f6d96ed141ffbb10236442972e7492067c4e8f077a794` | `9fce92c0b5bff0714abd3f9413fce325ce0d28e00dfc614e0f73e0bf5ceba90c` |
| Conexiones (= filas del CSV etiquetado) | 118.337 | 39.030 |
| Generado | 2026-09-28 | 2026-09-29 |

**Versión de Zeek:** 9.0.0 (`/opt/zeek/bin/zeek --version`). Es la única instalada en el Ubuntu de WSL; el conn.log no guarda la versión.

**Comandos exactos** (de `~/.bash_history`, shell interactivo de Ubuntu en WSL con `/opt/zeek/bin` en el PATH):

```
mkdir -p ~/zeek_ddos_C && cd ~/zeek_ddos_C
zeek -C -r /mnt/c/Users/prueba/Desktop/TrabajoFinalGrado/TFG/data/pcaps/ddos_ventana.pcap
cp ~/zeek_ddos_C/conn.log /mnt/c/Users/prueba/Desktop/TrabajoFinalGrado/TFG/data/zeek/ddos_ventana_conn.log

mkdir -p ~/zeek_benigno && cd ~/zeek_benigno
zeek -C -r /mnt/c/Users/prueba/Desktop/TrabajoFinalGrado/TFG/data/pcaps/benigno_1130_1330.pcap
cp ~/zeek_benigno/conn.log /mnt/c/Users/prueba/Desktop/TrabajoFinalGrado/TFG/data/zeek/benigno_1130_1330_conn.log
```

**Regla:** estos conn.log **no se regeneran**. Si alguna vez hubiera que hacerlo, se rehace todo lo que depende de ellos: etiquetas y truncados.

## Decisión: fronteras de conexión tomadas de Zeek y un pcap por ocurrencia de 5-tupla (2026-10-05)

**Decisión.** El truncador deja de decidir por su cuenta dónde empieza y acaba cada conexión: nada de timeouts de inactividad, cierre por FIN/RST ni temporizadores por analizador. Recibe el pcap y su conn.log de referencia, y asigna cada paquete TCP/UDP a una conexión de ese conn.log. Las conexiones de cada 5-tupla se numeran por `ts` (1, 2, 3...), y los N primeros paquetes de la k-ésima se escriben en `..._n{N}_occ{k}.pcap`, así que ningún fichero contiene dos conexiones con la misma 5-tupla. ICMP y el resto de IP que no es TCP/UDP van íntegros a `occ1`; lo que no es IP no se escribe. Zeek se pasa por cada `occ{k}` por separado y los conn.log se unen.

**Justificación.** Las fronteras de cada conexión se toman del conn.log de Zeek sobre el pcap completo. Asignar un paquete a su conexión es decidible en el momento en que el paquete llega: Zeek procesa la captura en orden y decide si un paquete abre una conexión nueva usando solo los paquetes anteriores (cierre previo, tiempo transcurrido, temporizadores vencidos). Las características solo usan los N primeros paquetes de cada conexión, así que no entra información posterior en el modelo.

**Alternativas descartadas:**

- **Conservar FIN/RST más allá de N:** introduce información futura. En LOIC, el RST es justo la firma del flujo completo.
- **Excluir las 5-tuplas reutilizadas:** afectaría sobre todo al ataque, porque LOIC reutiliza puertos.
- **Replicar los temporizadores de Zeek:** es frágil y depende de la versión. Ya pasó con el timeout TCP, que era de 5 min y no de 5 días.

**Implementación** (`src/capture/pcap_truncator.py`). Copia byte a byte con `RawPcapReader`/`RawPcapWriter`, la 5-tupla se lee a mano de los bytes, y los tiempos se comparan en microsegundos enteros con tolerancia de 1 µs. Tests (`test_pcap_truncator.py`, 4 casos, pasan):

- dos conexiones consecutivas en la misma 5-tupla van a `occ1` y `occ2`;
- un paquete fuera de todo intervalo se cuenta y no se escribe (a 1 µs del borde entra; a 2 µs, no);
- una conexión con menos de N paquetes pasa entera;
- copia byte a byte, con ICMP en `occ1` y la trama 802.3 descartada.

### Primera ejecución: el intervalo `[ts, ts + duration]` no cubre todos los paquetes de la conexión

Recuentos de control con n = 100.000:

| | `ddos_ventana` | `benigno_1130_1330` |
|---|---|---|
| Paquetes TCP/UDP sin conexión | **6.671** | **13.693** |
| Paquetes en más de una conexión | 0 | 0 |
| Conexiones sin paquetes | 0 | 0 |
| Ficheros K | 33 | 112 |
| Conexiones en occ1 / occ2 / occ3 / occ4 / occ5 | 65.467 / 18.090 / 16.996 / 15.663 / 2.033 | 30.572 / 3.293 / 2.176 / 1.054 / 601 |
| Tiempo del truncador | 20,3 s | 7,5 s |

Se para antes de Zeek. Los paquetes sin conexión son todos IPv4, casi todos TCP (6.666 y 13.673), y **todos de 5-tuplas que sí están en el conn.log**. El 98 % cae a menos de 1 s del borde de un intervalo.

**Causa.** El `duration` de Zeek deja de crecer cuando ve el cierre (el segundo FIN), pero los paquetes que llegan después y antes de que venza `tcp_close_delay` (FIN retransmitidos, ACK finales, RST) **siguen contando en `orig_pkts`/`resp_pkts` de esa conexión**.

- Ejemplo: `192.168.10.25:53615` → `192.168.10.50:6756`. `duration = 0,038274` termina exactamente en el FIN del cliente; detrás llegan 14 paquetes más, y Zeek cuenta 28 + 24 = 52, todos los del pcap.
- Ejemplo: `192.168.10.16:33446` ↔ `104.97.87.215:443`. El intervalo termina en el segundo FIN (241,833144 s), pero los RST y reintentos de los 5 s siguientes son de esa misma conexión. La siguiente conexión de la 5-tupla (`^dR`, `OTH`) empieza a los 249,018 s, más de 5 s después del cierre.

**Contraste (solo lectura, no implementado).** Regla alternativa: un paquete pertenece a la conexión **más reciente de su 5-tupla con `ts` ≤ t**. Mantiene la propiedad de decidibilidad (solo mira conexiones ya abiertas). Comparando los paquetes asignados con `orig_pkts + resp_pkts` de Zeek:

| | `ddos_ventana` | `benigno_1130_1330` |
|---|---|---|
| `[ts, ts + duration]`: conexiones con el mismo nº de paquetes que Zeek | 112.756 de 118.311 | 28.461 de 39.029 |
| Más reciente con `ts` ≤ t: ídem | **118.304** de 118.311 | **39.009** de 39.029 |
| Más reciente con `ts` ≤ t: paquetes sin conexión | 5 | 20 |

Los residuos de la regla alternativa son sobre todo UDP al puerto 88 (Kerberos): 3 paquetes asignados frente a los 4 de Zeek, probablemente datagramas fragmentados, porque los fragmentos no iniciales no llevan puertos. Hay además algún caso TCP con reutilización de puerto en el mismo microsegundo. No está investigado.

**Pendiente de decisión:** cómo definir la asignación (el apartado A.2 tal como estaba no se cumple en los datos). No se ha ejecutado Zeek ni la validación, y no se ha actualizado `results/validacion_truncador.txt`.

## Regla de asignación: conexión más reciente con `ts` ≤ t (2026-10-05)

> **SUSTITUIDO por** «Asignación en orden de llegada y cierre de la validación del truncador (2026-10-05)»: la comparación usa T = mayor timestamp visto en la 5-tupla, no el timestamp del propio paquete. Siguen vigentes la investigación de los residuos (fragmentación IP, desorden temporal) y el criterio «cero discrepancias sin causa identificada».

**Decisión.** Cada paquete TCP/UDP se asigna a la **conexión más reciente de su 5-tupla con `ts` ≤ tiempo del paquete** (tolerancia de 1 µs). Sustituye a la regla de intervalos `[ts, ts + duration]`.

**Por qué se sustituye.** Zeek sigue contando paquetes en una conexión después de su cierre (FIN retransmitidos, ACK final, RST durante `tcp_close_delay`), aunque su `duration` ya no crezca. Con la regla de intervalos quedaban fuera **6.671** paquetes en `ddos_ventana` y **13.693** en `benigno_1130_1330`.

**Decidibilidad.** La regla mantiene la propiedad del apartado F: solo usa conexiones ya iniciadas en el momento del paquete, y **ya no depende de `duration`**, que solo se conoce cuando la conexión ha terminado.

**Tests** (`test_pcap_truncator.py`, 5 casos, pasan):

- paquetes posteriores al cierre (FIN retransmitido, ACK final) se quedan en la conexión que cierran;
- dos conexiones consecutivas en la misma 5-tupla: cada paquete va a la suya;
- un paquete anterior a todas las conexiones de su 5-tupla se cuenta y no se escribe (tolerancia de 1 µs);
- una conexión con menos de N paquetes pasa entera;
- copia byte a byte.

**Recuentos de control (A.4):**

| | `ddos_ventana` | `benigno_1130_1330` |
|---|---|---|
| Paquetes TCP/UDP sin conexión | 5 | 20 |
| Paquetes ambiguos (dos inicios a menos de 1 µs) | 0 | 0 |
| Conexiones sin paquetes | 0 | 0 |
| Ficheros K | 33 | 112 |

### Investigación de los residuos (solo lectura)

**a) Kerberos UDP/88: fragmentación IP.** Los 25 paquetes sin conexión (5 + 20) son todos **fragmentos iniciales** de datagramas UDP: MF = 1, offset 0, 1.480 bytes de carga IP. Son peticiones Kerberos a `192.168.10.3:88` que no caben en una trama.

- Cada datagrama son 2 fragmentos (1.480 + 111 bytes). Además, cada uno **aparece duplicado** en el pcap (mismo IP ID, ~5 µs después), así que hay 4 fragmentos por petición. Lo mismo pasa con las respuestas.
- **Cómo cuenta Zeek:** un paquete por **datagrama reasamblado**, no por fragmento. En `192.168.10.50:45053 → .3:88`, Zeek da `orig_pkts = 2` con 4 fragmentos (original + duplicado), y `orig_ip_bytes = 3.222 = 2 × 1.611` (cabecera IP de 20 + 1.480 + 111).
- **Zeek fecha la conexión con el último fragmento**, cuando el datagrama queda reasamblado. El `ts` de la conexión es el del 2.º fragmento, 3–5 µs después del primero. Por eso el fragmento inicial queda antes del `ts` y fuera de la tolerancia.
- **El truncador sí reconoce el fragmento inicial como UDP** (lleva la cabecera UDP): el fragmento inicial de la copia duplicada se asigna bien. Los fragmentos no iniciales no llevan puertos y el truncador los trata como "IP que no es TCP/UDP", así que van íntegros a `occ1`.
- En total hay 5 datagramas fragmentados en `ddos_ventana` (20 fragmentos) y 21 en `benigno_1130_1330` (84 fragmentos), todos UDP/88.

**b) TCP `172.16.0.1:49540` → `192.168.10.50:80`: timestamps no monótonos, no puerto reutilizado en el mismo µs.** Al abrir la 2.ª conexión de la 5-tupla, el SYN-ACK del servidor (paquete 705.006, t = …146160) está en el fichero **antes** que el SYN del cliente (paquete 705.007, t = …146148, 12 µs **anterior**).

- Zeek procesa en orden de fichero: abre la conexión con el SYN-ACK (`ts` = …146160, `history` = `^hSADadfR`, invertida) y le atribuye el SYN que viene detrás.
- La regla por tiempo asigna ese SYN, de t menor que el `ts`, a la conexión anterior (14 frente a 13 paquetes).
- El pcap tiene **5.079** paquetes con timestamp menor que algún paquete anterior (`ddos_ventana`) y **267** (`benigno_1130_1330`), pero solo este cruza una frontera de conexión.

**c) Otros residuos:** ninguno.

### Validación (C y D) con la regla nueva (`results/validacion_truncador.txt`)

**Criterio de validación afinado:** "cero discrepancias **sin causa identificada**". Toda discrepancia que quede se clasifica con su causa y su recuento, por pcap y por N. La causa de cada 5-tupla se calcula sobre el pcap original antes de truncar:

- `fragmentacion_ip`: la 5-tupla tiene datagramas fragmentados;
- `desorden_temporal`: algún paquete va a una conexión distinta según el tiempo o según el orden del fichero.

| pcap | N | Truncador | Zeek (suma de los K ficheros) | K | Discrepancias | Por causa |
|---|---|---|---|---|---|---|
| `ddos_ventana` | 100.000 | 19,7 s | 53,3 s | 33 | 12 | 10 `fragmentacion_ip`, 2 `desorden_temporal` |
| `ddos_ventana` | 1 | 10,6 s | 15,9 s | 33 | 10 | 10 `fragmentacion_ip` |
| `ddos_ventana` | 2 | 11,8 s | 16,6 s | 33 | 10 | 10 `fragmentacion_ip` |
| `ddos_ventana` | 4 | 12,2 s | 23,2 s | 33 | 10 | 10 `fragmentacion_ip` |
| `benigno_1130_1330` | 100.000 | 7,6 s | 48,8 s | 112 | 40 | 40 `fragmentacion_ip` |
| `benigno_1130_1330` | 1 | 5,1 s | 36,4 s | 112 | 40 | 40 `fragmentacion_ip` |
| `benigno_1130_1330` | 2 | 5,5 s | 38,7 s | 112 | 40 | 40 `fragmentacion_ip` |
| `benigno_1130_1330` | 4 | 6,0 s | 42,2 s | 112 | 40 | 40 `fragmentacion_ip` |

**Resultado: 0 discrepancias sin causa identificada.** Detalle de cada causa:

- **`fragmentacion_ip`** (5 conexiones en `ddos_ventana`, 20 en `benigno_1130_1330`): cada una cuenta **dos** discrepancias, una ausente y una sobrante. En el truncado, la conexión existe pero con `ts` desplazado 1–2 µs, el del último fragmento de la copia duplicada, porque el fragmento inicial de la primera copia se descarta. Por eso el emparejamiento por 5-tupla + `ts` falla. Además, la conexión truncada pierde ese datagrama (`orig_pkts` = 1 en lugar de 2). Son conexiones benignas (Kerberos contra el controlador de dominio).
- **`desorden_temporal`** (1 conexión, solo en `ddos_ventana` con n = 100.000): sobra una conexión de 1 paquete (el SYN que se queda solo en `occ1`), y la conexión real tiene `orig_pkts` 8 en lugar de 9. Con n = 1, 2 y 4 no aparece: la conexión anterior ya ha agotado sus N paquetes y ese SYN se descarta.
- En `benigno_1130_1330` con n = 100.000, todos los demás campos de todas las conexiones emparejadas coinciden. En `ddos_ventana` solo difiere la conexión del desorden temporal.

Los conn.log de n = 4 se han escrito como **provisionales**: `data/zeek/ddos_ventana_n4_conn_provisional.log` y `data/zeek/benigno_1130_1330_n4_conn_provisional.log`. `data/truncados/` y los `*_val_*` **no se borran** hasta que la validación se dé por buena.

## Asignación en orden de llegada y cierre de la validación del truncador (2026-10-05)

### Artefactos de referencia en solo lectura

Se marcan con `attrib +R` y se recalcula su SHA-256:

| Fichero | SHA-256 | Comprobación |
|---|---|---|
| `data/pcaps/ddos_ventana.pcap` | `0fb4e4de185cc212991f6d96ed141ffbb10236442972e7492067c4e8f077a794` | coincide con el anotado |
| `data/pcaps/benigno_1130_1330.pcap` | `9fce92c0b5bff0714abd3f9413fce325ce0d28e00dfc614e0f73e0bf5ceba90c` | coincide con el anotado |
| `data/zeek/ddos_ventana_conn.log` | `b1af1d2f9c0e3668c77f71a65cac8c069d5717fe514beb786daa2c851747f583` | coincide con el anotado |
| `data/zeek/benigno_1130_1330_conn.log` | `5f9d1efa85b88a7594d8e62a5b0acb2baaad62ba59aabbf8a6183cb42a208afe` | coincide con el anotado |
| `data/pcaps/Friday-WorkingHours.pcap` | `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` | **sin hash previo**: primera anotación, queda como referencia |

### Nueva regla: asignación con el mayor timestamp visto en la 5-tupla

Cada paquete TCP/UDP se asigna a la conexión más reciente de su 5-tupla con `ts` ≤ **T**, donde T es el **mayor timestamp visto hasta ese momento en esa 5-tupla** (incluido el del paquete actual), no el timestamp del propio paquete. La tolerancia sigue en 1 µs.

**Motivo.** El pcap tiene **5.079** paquetes con timestamp no monótono (267 en `benigno_1130_1330`). Zeek procesa en orden de fichero, que es el orden de llegada. Con la regla anterior, 1 conexión LOIC (`172.16.0.1:49540` → `192.168.10.50:80`) perdía su SYN: el SYN-ACK está escrito antes que el SYN, y el SYN es 12 µs anterior. Con N = 14-15 eso habría afectado al barrido. La regla sigue siendo decidible en el momento de llegada del paquete, porque T solo usa paquetes ya vistos.

Test añadido (`test_pcap_truncator.py`, caso 5): un SYN-ACK escrito antes que su SYN, con el SYN 12 µs anterior. Ambos quedan en la conexión que abre el SYN-ACK, y la anterior no recibe el SYN. Los 6 casos pasan.

### Validación (`results/validacion_truncador.txt`)

| pcap | N | Truncador | Zeek (suma de K ficheros) | K | Discrepancias |
|---|---|---|---|---|---|
| `ddos_ventana` | 100.000 | 21,1 s | 55,6 s | 33 | 10 `fragmentacion_ip` |
| `ddos_ventana` | 1 | 11,2 s | 13,5 s | 33 | 10 `fragmentacion_ip` |
| `ddos_ventana` | 2 | 11,3 s | 16,9 s | 33 | 10 `fragmentacion_ip` |
| `ddos_ventana` | 4 | 11,7 s | 23,5 s | 33 | 10 `fragmentacion_ip` |
| `benigno_1130_1330` | 100.000 | 7,3 s | 48,3 s | 112 | 40 `fragmentacion_ip` |
| `benigno_1130_1330` | 1 | 4,8 s | 36,6 s | 112 | 40 `fragmentacion_ip` |
| `benigno_1130_1330` | 2 | 5,0 s | 37,8 s | 112 | 40 `fragmentacion_ip` |
| `benigno_1130_1330` | 4 | 5,1 s | 39,3 s | 112 | 40 `fragmentacion_ip` |

En cada N las discrepancias son 5 + 5 (`ddos_ventana`) y 20 + 20 (`benigno_1130_1330`), ausentes + sobrantes de las mismas conexiones Kerberos. Hay **cero por `desorden_temporal`** y **cero sin causa identificada**. Con n = 100.000, todas las conexiones emparejadas coinciden en todos los campos salvo `uid`.

**Resultado: la validación pasa.** Los conn.log de n = 4 quedan como definitivos: `data/zeek/ddos_ventana_n4_conn.log` y `data/zeek/benigno_1130_1330_n4_conn.log` (copias idénticas de los `_provisional`).

### Limitación aceptada: fragmentos IP no iniciales

El truncador no reconoce los fragmentos IP no iniciales: no llevan puertos y van íntegros a `occ1`.

- **Alcance:** 25 conexiones Kerberos benignas (5 + 20) de unas 157.000. En ellas, `orig_pkts` es 1 en lugar de 2 y el `ts` está desplazado 1-2 µs.
- **Clase de ataque:** no le afecta.
- **Decisión:** se documenta y no se corrige, para no añadir complejidad al truncador.

**Umbral fijado de antemano:** si en otro pcap la fragmentación afecta a **más del 0,1 % de las conexiones**, o a **alguna de la clase de ataque**, se implementa el tratamiento de fragmentos.

### Pendiente para la propagación de etiquetas

Las etiquetas se calculan sobre el conn.log de referencia y hay que trasladarlas a los conn.log truncados. El emparejamiento se hará en dos pasos:

1. Por 5-tupla + `ts` exacto.
2. Para las que no emparejen, por 5-tupla con |diferencia de `ts`| ≤ 10 µs y candidato único.

Así las 25 conexiones con el `ts` desplazado no se convierten en filas `NONE`.

### Limpieza y trazabilidad

**Limpieza.** Se borran los ficheros regenerables:

- `data/truncados/` salvo los `*_n4_occ*.pcap`;
- `data/zeek/*_val_*`, `data/zeek/occ/` y los `*_n4_conn_provisional.log`;
- `data/zeek/ddos_ventana_nmax_conn.log` (del truncador antiguo);
- en WSL, `~/occ/` y `~/val_*`.

Libera 3.385 MB en Windows (1.035 ficheros) y 401 MB en WSL.

**Commit local** `75a60fcdebf0e1d84a7c42c92a0ae66b76c710d3` ("truncador validado: asignación en orden de llegada, un pcap por ocurrencia de 5-tupla"). Contiene:

- `src/capture/pcap_truncator.py` y `test_pcap_truncator.py`;
- `src/validation/validate_truncator.py`;
- los `__init__.py` de ambos paquetes;
- `src/labeling/label_conn.py`, porque el truncador y la validación importan de él `read_conn_log`.

**conn.log de n = 4** (solo lectura, `attrib +R`):

| Fichero | SHA-256 |
|---|---|
| `data/zeek/ddos_ventana_n4_conn.log` | `0c1efbc7f278af086ae21c6471cefd168fba7eaffb067bdc819f5da5e3eac2f3` |
| `data/zeek/benigno_1130_1330_n4_conn.log` | `dec191251954df4a4e42d70d16c863b083edf7df03bb093558169dfd848c7797` |

Los pcaps de los que salen se conservan como entrada de esos logs: `data/truncados/ddos_ventana_n4_occ{1..33}.pcap` (40,8 MB) y `data/truncados/benigno_1130_1330_n4_occ{1..112}.pcap` (17,6 MB).

## Referencia J48 con los dos CSV (2026-10-05)

**Sustituye a la referencia del "Primer J48 sobre el DDoS con flujo completo"**, que solo usaba `ddos_ventana` y el etiquetado antiguo. El ARFF y el resultado antiguos se archivan en `data/weka/obsoleto/ddos_full_solo_ddos_ventana.arff` y `results/obsoleto/ddos_full_j48_s1_solo_ddos_ventana.txt`.

**Prueba de la cadena, no referencia definitiva:** falta decidir zeek-flowmeter.

### Cambios

- `escribir_arff` acepta una **lista de CSV**. Los concatena con una columna `origen` (nombre del fichero), solo para trazabilidad.
  - La lista blanca de columnas deja fuera `origen` y `motivo`. Comprobado en el ARFF: 11 atributos y ninguna mención a `motivo`, `origen` ni a los valores de `motivo`.
- `DOMINIO_SERVICE` se recalcula sobre la **unión** de `ddos_ventana_labeled.csv` y `benigno_1130_1330_labeled.csv`. Único valor nuevo: **`gssapi_krb_smb`** (solo aparece en el bloque benigno). No desaparece ninguno. Filas que caen en `other`: 0.

### ARFF (`data/weka/ddos_full.arff`)

| Origen | DDoS | BENIGN | EXCLUIDO (fuera) |
|---|---|---|---|
| `ddos_ventana_labeled.csv` | 94.614 | 22.239 | 1.484 |
| `benigno_1130_1330_labeled.csv` | 0 | 37.524 | 1.506 |
| **Total escrito** | **94.614** | **59.763** | — |

Son 154.377 instancias, el total esperado.

### Resultado (`results/ddos_full_j48_s1.txt`, validado por contenido)

```
java "-Duser.language=en" "-Duser.country=US" -Xmx4g -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.classifiers.trees.J48 -t data\weka\ddos_full.arff -x 10 -s 1 -v -C 0.25 -M 2
```

- Total Number of Instances: **154.377**. Aciertos: 154.376 (99,9994 %).
- DDoS: precision 1,000, recall 1,000, F-Measure 1,000 (redondeado a 3 decimales).
- Matriz de confusión:

  ```
       a     b   <-- classified as
   59762     1 |     a = BENIGN
       0 94614 |     b = DDoS
  ```

  **1 falso positivo** (una BENIGN clasificada como DDoS en la validación cruzada) y **0 falsos negativos**.

- Árbol (3 hojas, tamaño 5):

  ```
  orig_bytes <= 20
  |   orig_bytes <= 2: BENIGN (2055.0)
  |   orig_bytes > 2: DDoS (94614.0)
  orig_bytes > 20: BENIGN (57708.0)
  ```

**Cambio respecto al árbol anterior.** El anterior era `resp_bytes > 11594` y `orig_bytes <= 136` → DDoS. El nuevo **ya no usa `resp_bytes`** (una propiedad de la víctima). Separa solo por `orig_bytes`: DDoS si 2 < `orig_bytes` ≤ 20, que en la práctica es "exactamente 20", porque las 94.614 conexiones DDoS tienen `orig_bytes = 20`, la petición de LOIC.

El árbol entrenado con todos los datos clasifica bien todas las instancias de entrenamiento: ninguna BENIGN tiene 2 < `orig_bytes` ≤ 20. El falso positivo sale de un pliegue de la validación cruzada, cuyo árbol tendría un umbral algo distinto; no se ha identificado la instancia.

### Las 11 conexiones web legítimas (`172.16.0.1` → `192.168.10.50:80`/TCP, BENIGN)

| ts | orig_bytes | resp_bytes | orig_pkts | resp_pkts | conn_state | service | Árbol |
|---|---|---|---|---|---|---|---|
| 1499438867.186107 | 1.159 | 2.154 | 9 | 7 | SF | http | BENIGN |
| 1499438867.361485 | 0 | 0 | 4 | 2 | SF | – | BENIGN |
| 1499438875.862684 | 0 | 0 | 4 | 2 | SF | – | BENIGN |
| 1499439229.584619 | 0 | 0 | 4 | 2 | SF | – | BENIGN |
| 1499439229.548738 | 1.396 | 11.670 | 11 | 9 | SF | http | BENIGN |
| 1499439235.466520 | 1.387 | 8.559 | 13 | 8 | SF | http | BENIGN |
| 1499441877.184978 | 703 | 1.412 | 7 | 6 | SF | http | BENIGN |
| 1499443533.754382 | 703 | 1.414 | 7 | 6 | SF | http | BENIGN |
| 1499443540.377580 | 703 | 1.414 | 7 | 6 | SF | http | BENIGN |
| 1499443554.241984 | 0 | 0 | 4 | 2 | SF | – | BENIGN |
| 1499443560.743626 | 703 | 1.413 | 7 | 6 | SF | http | BENIGN |

**Predicción registrada: se cumple.** Ninguna de las 11 acaba como falso positivo. Matiz: el razonamiento ("peticiones de 700-1.400 bytes, un orden de magnitud por encima del umbral") vale para **7 de las 11**. Las otras 4 tienen `orig_bytes = 0` (conexiones sin carga) y salen BENIGN por la hoja `orig_bytes <= 2`, no por superar el umbral.

### Trazabilidad del ARFF (2026-10-20)

- `data/weka/ddos_full.arff`: SHA-256 `0137e6225343db0173a039b5ffe322f261cb09bf012000d1adafc8d449a62715`.
- Lo genera `escribir_arff` de `src/ml/prepare_weka.py` con `src/ml/weka_schema.py`, versionados en el commit `48db9ca`.
- Comprobado regenerándolo con ese código a partir de los dos CSV etiquetados: el fichero sale idéntico byte a byte (mismo SHA-256).

## Versiones exactas del entorno (2026-10-20)

| Herramienta | Versión | Dónde |
|---|---|---|
| Python | 3.14.4 | `.venv` del proyecto (Windows) |
| Scapy | 2.7.0 | `.venv`; fijada en `requirements.txt` |
| pandas | 3.0.5 | `.venv`; fijada en `requirements.txt` (numpy 2.5.1) |
| Java | OpenJDK 17.0.19 LTS, Amazon Corretto 17.0.19.10.1 (build 17.0.19+10-LTS) | Windows |
| Weka | 3.8.6 (`weka.core.Version`) | `C:\Program Files\Weka-3-8-6\weka.jar` |
| Zeek | 9.0.0 | `/opt/zeek/bin/zeek`, Ubuntu 22.04.1 LTS en WSL |
| tshark | 3.6.2 (paquete 3.6.2-2) | Ubuntu 22.04.1 LTS en WSL |

## Barrido del DDoS: decisiones D1-D6 (2026-10-26 14:14, antes de ejecutar nada)

Valores fijados en `src/ml/config_barrido.py` (commit `374eccf`). Cada decisión cambia el comportamiento solo a través de su constante; las opciones no elegidas existen en el código y tienen test.

| | Constante | Valor | Motivo |
|---|---|---|---|
| D1 | `POLITICA_AUSENTES` | `"abortar"` | La validación del 05/10 dio cero conexiones ausentes; una ausencia es un fallo del pipeline, no un dato. |
| D2 | `KERBEROS_FRAGMENTADAS` | `"excluir"` | 26 conexiones benignas (0,017 %) con fragmentación IP que el truncador no trata; 25 de ellas causaron discrepancia en la validación del 05/10 y la 26.ª (`CqRiZF3GXe25m04gm9`) no, porque su primer fragmento llega 1 µs antes del `ts`, dentro de la tolerancia. Se excluyen todas por el fenómeno, no por el margen. Excluirlas permite comprobar que el ARFF de "full" y el de n = 100.000 son idénticos. Precedente: Ivars poda las conexiones mal procesadas por Zeek. (Corregido el 2026-10-26: el primer cálculo de la sección 2 dio 26, no 25; ver «Exclusiones adicionales».) |
| D3 | `NO_TCP_UDP` | `"excluir"` | 2 conexiones benignas que el truncador no recorta; mantenerlas metería características de flujo completo en cada N. |
| D4 | `SEMILLAS` | 1..10 | Como Guarino et al. (media y desviación sobre 10 particiones); equivale a 10 repeticiones de validación cruzada de 10. |
| D5 | `HERRAMIENTA_BARRIDO` | `"script"` | Los comandos exactos de Weka quedan registrados para el anexo, el F1 se calcula desde los recuentos y el barrido es reanudable. |
| D6 | `CRITERIO_PRINCIPAL` | `"media"` | La propuesta promete un valor por ataque; la distribución por semilla se reporta como medida de estabilidad. |

Resto de parámetros: rejilla N = 1..15 más "full"; umbrales p = 0,90 / 0,95 / 0,99, principal 0,95; F1 mínimo de la referencia 0,90; clasificador del barrido J48 (RandomForest y PART, solo tras confirmación). Los tres se lanzan con las opciones por defecto de Weka 3.8.6, sin opciones del clasificador.

**Regla "sin_datos" del DDoS**, tal como está en `src/labeling/label_conn.py` (líneas 92, 110-112 y 118-119): dentro de la franja documentada (`ts` entre 1499453760 y 1499454960, extremos incluidos), una conexión con el patrón del ataque (`172.16.0.1` → `192.168.10.50`, TCP, puerto 80) se etiqueta DDoS si `orig_bytes > 0`; si `orig_bytes` es 0 o está vacío (`-`, leído como NaN), se excluye con motivo `sin_datos`. `resp_bytes` no interviene. En `ddos_ventana` excluye 0 conexiones.

## Barrido del DDoS: exclusiones adicionales (2026-10-26)

`src/ml/exclusiones.py` genera `data/labeled/exclusiones_adicionales.csv` (columnas `origen`, `uid_ref`, `motivo`) sin tocar los CSV etiquetados. La detección de fragmentos reutiliza la de la validación (`_extraer` del truncador y `_fragmento_inicial` de `validate_truncator.py`) sobre el pcap **original**.

| pcap | `fragmentacion_ip` (D2) | `no_truncable` (D3) | Etiqueta |
|---|---|---|---|
| `ddos_ventana` | 5 | 1 | todas BENIGN |
| `benigno_1130_1330` | **21** | 1 | todas BENIGN |
| **Total** | **26** | **2** | 28 filas |

**Se esperaban 20 en `benigno_1130_1330` y salen 21.** La regla escrita es "conexiones UDP de referencia cuya 5-tupla tiene datagramas IPv4 fragmentados", y la conexión 21.ª (`CqRiZF3GXe25m04gm9`, `192.168.10.16:33573` → `192.168.10.3:88`, Kerberos) la cumple. No apareció en la validación del 05/10 porque su primer fragmento llega solo 1 µs antes del `ts` de Zeek, dentro de la tolerancia del truncador, que la asigna bien:

| Paquete | Tiempo respecto al `ts` | Fragmento |
|---|---|---|
| 282368 | −1 µs | inicial (MF = 1, offset 0), 1.514 bytes |
| 282369 | 0 µs | segundo (offset 1480), 113 bytes |
| 282370 | +47 µs | inicial, copia duplicada |
| 282371 | +49 µs | segundo, copia duplicada |

**Decisión (opción a):** se mantiene la regla tal como está escrita. El criterio es el fenómeno que el truncador no trata, no si causa discrepancia con 1 µs de margen. Se excluyen las 26.

**Control de la lista base L (apartado 3a):** 154.377 − 26 − 2 = **154.349 filas** (antes se esperaban 154.350).

**Fichero:** `data/labeled/exclusiones_adicionales.csv`, 28 filas, SHA-256 `3a5a336453769953a591d26409e4dc29047df5ae442fc33a7c06f8c0eca434c0`, solo lectura (`attrib +R`). Test: `src/ml/test_exclusiones.py` (las dos opciones de D2 y de D3, y opción desconocida → error).

## Barrido del DDoS: constructor de ARFF por N y PARADA 1 (2026-10-26)

**Constructor** (`construir_arff` en `src/ml/prepare_weka.py`, commit `ff7c3e1`):
- La lista base L es la referencia sin EXCLUIDO, en el orden de `PCAPS` y de cada CSV.
- Cada conexión del conn.log truncado se empareja con la de referencia en dos pasos (el 2.º solo con D2 = `"tolerancia"`) y se exige emparejamiento 1:1.
- Todos los ARFF usan la relación `ddos` y van acompañados de un CSV de clave alineado fila a fila.
- `escribir_arff` comparte con él la lista blanca, el tratamiento de NaN, la validación de dominios y la escritura, y sigue reproduciendo byte a byte el ARFF del 05/10.
- El ARFF del 05/10 se archiva como `data/weka/obsoleto/ddos_full_2026-10-05.arff` (SHA-256 `0137e622…a62715`, sin cambios).
- `prepare_weka` se ejecuta ahora como paquete: `python -m src.ml.prepare_weka <n|full>`.

**Lista base L:** 154.349 filas (control cumplido): 94.614 DDoS y 59.735 BENIGN.

**Logs truncados** (`src/validation/generar_logs_rejilla.py`). Reutiliza el truncador, Zeek por ocurrencia, la unión, la comprobación y el diagnóstico de causas de `validate_truncator.py`. Si el log ya existe, compara su hash con el anotado aquí en lugar de regenerarlo.

| conn.log | SHA-256 | Comprobación |
|---|---|---|
| `data/zeek/ddos_ventana_n4_conn.log` | (ya anotado) | reutilizado: hash igual al anotado; 10 discrepancias, todas `fragmentacion_ip` |
| `data/zeek/benigno_1130_1330_n4_conn.log` | (ya anotado) | reutilizado: hash igual al anotado; 40 discrepancias, todas `fragmentacion_ip` |
| `data/zeek/ddos_ventana_n100000_conn.log` | `0d0003ca7930ac261a88bff289a3ccee1abddef3483bfe1de50363c7d6d80dad` | nuevo; truncador 20,1 s, Zeek 65,0 s (33 ficheros); 10 `fragmentacion_ip` |
| `data/zeek/benigno_1130_1330_n100000_conn.log` | `83296da373b8a6b8f532301cd4dde3e5649aa7463aad7b2040eb1aa78c343547` | nuevo; truncador 8,5 s, Zeek 51,9 s (112 ficheros); 40 `fragmentacion_ip` |

Los dos logs nuevos quedan en solo lectura. Ninguna discrepancia sin causa.

**PARADA 1 (full, n = 4 y n = 100.000):**

| | full | n = 4 | n = 100.000 |
|---|---|---|---|
| Filas de L | 154.349 | 154.349 | 154.349 |
| Emparejadas exacto / tolerancia | 154.349 / 0 | 154.349 / 0 | 154.349 / 0 |
| Filas NONE | 0 | 0 | 0 |
| Truncadas descartadas: emparejadas con EXCLUIDO | — | contiguo 1.069, red_atacante 1.896, bot_icmp 25, no_truncable 2, fragmentacion_ip 1 | ídem |
| Truncadas descartadas: sobrantes | — | fragmentacion_ip 25 | fragmentacion_ip 25 |
| Filas con service `other` | 0 | 0 | 0 |
| DDoS / BENIGN | 94.614 / 59.735 | 94.614 / 59.735 | 94.614 / 59.735 |

De las 26 conexiones con fragmentación, 25 aparecen en el log truncado con el `ts` desplazado y se descartan como sobrantes; la 26.ª (`CqRiZF3GXe25m04gm9`) empareja exactamente con su fila EXCLUIDO.

**Comprobación full frente a n = 100.000:**
- `ddos_full.arff` y `ddos_n100000.arff` son **idénticos byte a byte**, también sin la línea `@relation`. SHA-256 de ambos: `620b9b4753404436293ad570649aece5ee311cf3632a9776e9bba38243896fa0`.
- Sus CSV de clave coinciden en todas las columnas. De hecho, el fichero entero es idéntico (SHA-256 `8b0fcdec94e83a0e0ee6bb9c0182a85a9217044dd86c3a98e95a95ed8283e97d`): con n = 100.000 también `emparejamiento` (todo `exacto`) y `completa` (todo verdadero) coinciden.

**PARADA 1 revisada: conforme.** Limpieza posterior:
- Se borran los 145 pcaps `occ` de n = 100.000 (1.701 MB). Se conserva su conn.log unido, con el hash registrado arriba.
- Se conservan los conn.log intermedios de `data/zeek/occ/`.
- Se borra `src/capture/capturer.py`, un fichero vacío sin versionar que había quedado tras mover el código a `src/legacy/`.

## Barrido del DDoS: logs truncados de toda la rejilla (2026-10-26)

`src/validation/generar_logs_rejilla.py --borrar-occ 1 … 15`. Para cada pcap y cada N:
- truncador, Zeek `-C` por ocurrencia y unión;
- comprobación de la validación (cada conexión con min(N, paquetes de referencia), sin ausentes ni sobrantes salvo causas identificadas). Se habría parado ante cualquier discrepancia que no fuera `fragmentacion_ip`;
- log en solo lectura y pcaps `occ` borrados en cuanto el log pasa la comprobación (salvo n = 4, que se conservan).

n = 4 se reutiliza: su hash coincide con el anotado y repasa la comprobación. Resultado: **ninguna parada**; en todos los N, las únicas discrepancias son las de `fragmentacion_ip` ya conocidas. La tabla completa por pcap está en `results/logs_rejilla.csv`.

**Tabla para la memoria:**

| N | Conexiones (ddos_ventana / benigno) | Discrepancias por causa (ddos_ventana / benigno) | Truncado (s) | Zeek (s) |
|---|---|---|---|---|
| 1 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 14,6 / 6,6 | 19,8 / 40,8 |
| 2 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 15,9 / 6,6 | 20,8 / 37,6 |
| 3 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 16,3 / 5,7 | 22,0 / 37,3 |
| 4 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 11,7 / 5,1 * | 23,5 / 39,3 * |
| 5 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 14,9 / 5,8 | 27,6 / 38,8 |
| 6 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 18,1 / 6,2 | 53,9 / 39,9 |
| 7 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 20,4 / 6,2 | 63,8 / 41,3 |
| 8 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 21,3 / 6,0 | 64,6 / 43,7 |
| 9 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 25,5 / 6,9 | 70,2 / 45,1 |
| 10 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 24,6 / 6,4 | 68,4 / 46,2 |
| 11 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 23,0 / 6,4 | 67,8 / 46,8 |
| 12 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 21,5 / 7,0 | 59,0 / 48,0 |
| 13 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 22,5 / 7,7 | 57,1 / 49,1 |
| 14 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 24,7 / 7,3 | 56,5 / 49,5 |
| 15 | 118.337 / 39.030 | fragmentacion_ip 10 / 40 | 23,8 / 7,0 | 55,9 / 49,3 |

| conn.log | SHA-256 |
|---|---|
| `data/zeek/benigno_1130_1330_n1_conn.log` | `aa3f06c352664a6317c02e89dd04ab31914262f1b2b839a176f962184bc29e98` |
| `data/zeek/benigno_1130_1330_n2_conn.log` | `7946197daf5a41112884fedde90f110064df4c0ef1d351ad67292fd84707bb4a` |
| `data/zeek/benigno_1130_1330_n3_conn.log` | `e01e2843e3b0b84cdb235ca67f2d3ff489e466bdcf4648e35eeccfb4b8667c32` |
| `data/zeek/benigno_1130_1330_n5_conn.log` | `6a7b709a1f27f9440a486b21450813038153727b5659c6c6fec0be182c24b66e` |
| `data/zeek/benigno_1130_1330_n6_conn.log` | `29dd7e389b660fd082a2065adf0a6f488f6713e6b040f01c0cbb2c1894f3845c` |
| `data/zeek/benigno_1130_1330_n7_conn.log` | `9aec1ae203abd45d4c39ab7339c4d401a42c99dccaab03a67fedbe3c3a91ddcd` |
| `data/zeek/benigno_1130_1330_n8_conn.log` | `4f3a8684bc35ae2671c9ccb1be9efba531a9981e68fa8f8d84d82cd94d198b90` |
| `data/zeek/benigno_1130_1330_n9_conn.log` | `5abd9ef424e95a63e997cdab057c85a753359c6a45ec105355c9f9b5db7c967c` |
| `data/zeek/benigno_1130_1330_n10_conn.log` | `df823f55f4bce19ee9fce35b7c070f59f5852b9351c44d1d390b021a3cb762ed` |
| `data/zeek/benigno_1130_1330_n11_conn.log` | `34fe26c700b2fabb0e8441eb650a57b510ebc83c0adb4ed36120cfd97987fc81` |
| `data/zeek/benigno_1130_1330_n12_conn.log` | `7bc8130a1a1326530087ecac6120efbe1063d0295f14140e79d58d9f11475dcf` |
| `data/zeek/benigno_1130_1330_n13_conn.log` | `4885b0374d2bf36d5be2f3aeea0b626f8564d15fd641d6f831da2cfa03571c56` |
| `data/zeek/benigno_1130_1330_n14_conn.log` | `bc7a57e875682d714a07dafbc3006ba8523735ca7f832932c4f2e9f5f566995b` |
| `data/zeek/benigno_1130_1330_n15_conn.log` | `3e1da0904cab76fd9c1f27de73b3d0e78b75bcccc1ade918fa71bcd4c969962d` |
| `data/zeek/ddos_ventana_n1_conn.log` | `d45f62186676c6b9dc9ecb4352f43eda99bc22e91826336077a611fbe355c4b5` |
| `data/zeek/ddos_ventana_n2_conn.log` | `99f2b153a30bedc459703fe8bfe4131cddf649aa7625c2131d1d0d449c52773d` |
| `data/zeek/ddos_ventana_n3_conn.log` | `4a7ffde35ab665f4b7e5105256306a15916596c52080d94baa725fc67744247b` |
| `data/zeek/ddos_ventana_n5_conn.log` | `3559a99d2de1664519c9c3e77b7c13a79a42f39b210313d6b88a8738bbb5006d` |
| `data/zeek/ddos_ventana_n6_conn.log` | `3a690ba6b167ebf7501e823e6c9cf32932b9dd753d123af8312ce83143afa6af` |
| `data/zeek/ddos_ventana_n7_conn.log` | `77e596ad91f75751bf4df162aa94930683e178840169b5cd3e732fcf675eb83a` |
| `data/zeek/ddos_ventana_n8_conn.log` | `a3952b7a420df2403a855d4adadd05ff2b6b4cde7bc34300f1699e69e34911eb` |
| `data/zeek/ddos_ventana_n9_conn.log` | `efe8520d51cc1f7d7ab8059f83299d25f889afc3ff11e956d2b67c76eba6fb42` |
| `data/zeek/ddos_ventana_n10_conn.log` | `e086a72a6807015de939ed358558a6b3a5d041b83a031a757daa108eccc4f567` |
| `data/zeek/ddos_ventana_n11_conn.log` | `6d52847b894021c908bbc9a5963dd011e5fca82313de4c8e67c19514ff1729a7` |
| `data/zeek/ddos_ventana_n12_conn.log` | `0c61ad4454d8cdc6c5a10a56380a25fe87a680b0c43f391fac1700c0e1d18cdd` |
| `data/zeek/ddos_ventana_n13_conn.log` | `9c5812eb9fcea593d05d2e1a1ecd8c284d0d2e02bf4feeedbfb7b58ea005bf31` |
| `data/zeek/ddos_ventana_n14_conn.log` | `ac077610b8e873b13320aa1624bd57f1fcea67a26c2a37fb61cf661ecd035e43` |
| `data/zeek/ddos_ventana_n15_conn.log` | `c5654f47ad0dfa09caba62ea343d9277dd26e24003e24f1fa23153feaf51fc9e` |

\* n = 4: tiempos de la validación del 05/10 (misma regla de asignación, commit `75a60fc`); el log no se ha regenerado.

Los tiempos son de un único portátil (Windows + WSL) y son orientativos. Durante los primeros N de `ddos_ventana` se ejecutó a la vez una prueba corta de Weka (unos 15 s), por lo que esos tiempos pueden estar ligeramente inflados. En `ddos_ventana`, el tiempo de Zeek sube de unos 20-28 s (N ≤ 5) a 54-70 s (N ≥ 6).
## Barrido del DDoS: ARFF y claves de N = 1..15 y registro antes del barrido (2026-10-26)

`python -m src.ml.prepare_weka <n>` para n = 1..15 (n = 4 se reconstruye y sale idéntico byte a byte al de la PARADA 1).

**Comprobaciones en todos los n:**
- Invariantes del apartado 3g frente a la clave de `full` (mismo número de filas, mismo `uid_ref` y misma `label` en cada fila): cumplidos.
- L = 154.349 filas (94.614 DDoS y 59.735 BENIGN); 154.349 emparejadas en el paso exacto; 0 filas NONE.
- Filas truncadas descartadas, iguales en todos los n: emparejadas con EXCLUIDO (contiguo 1.069, red_atacante 1.896, bot_icmp 25, no_truncable 2, fragmentacion_ip 1) y 25 sobrantes por `fragmentacion_ip`.

**`service = other` en N ≥ 9.** Entre 43 y 56 filas, todas BENIGN (0,03 %), caen en `other`. Zeek asigna a algunas sesiones SMB un servicio parcial que no aparece con el flujo completo, y por tanto no está en `DOMINIO_SERVICE`:
- N = 9-10: `gssapi` (43 en `benigno_1130_1330`, 13 en `ddos_ventana`);
- N = 11: `gssapi,smb` (35 / 11);
- N ≥ 12: `gssapi,smb` (33 / 10).

Con el flujo completo, esas sesiones acaban como `gssapi,ntlm,smb`, `gssapi,smb,krb`, etc. La especificación prevé `other` para estos casos; pendiente de decidir si se amplía `DOMINIO_SERVICE`.

**Hashes (sección 9).** Los genera el código del commit `ff7c3e1` (constructor; `prepare_weka.py`, `weka_schema.py`, `exclusiones.py` y `config_barrido.py` no han cambiado desde entonces), ejecutado en el commit `16cd683`. `exclusiones_adicionales.csv`: SHA-256 `3a5a3364…eca434c0`, ya anotado en la sección 2.

| n | ARFF (SHA-256) | CSV de clave (SHA-256) | service `other` |
|---|---|---|---|
| full | `620b9b4753404436293ad570649aece5ee311cf3632a9776e9bba38243896fa0` | `8b0fcdec94e83a0e0ee6bb9c0182a85a9217044dd86c3a98e95a95ed8283e97d` | 0 |
| 1 | `90a7805d5c3de280b5f8b31edd3dcbc50e90a54eb660447ca8503f7c78d4f5b5` | `8a7d2c8b9ef964dcfbe382f1dfbafcc7638275536926a9ad18a3bd7d7065873d` | 0 |
| 2 | `2431b17a682bc0d3d31773cc7f236b549fd9394822da5cc0a3307ab19ef9b258` | `e29d3d7956b93730b48cdb283a3e3551f7b4eb43c400bf9774087de011e01321` | 0 |
| 3 | `652d00fef9cd5cde39093ae3f3366d6326399aef8ec90d1faed192f5fb910b77` | `d2f9a110cabe1dc060ee759b15da2f45b9e8d91e410a14bbb9d966a0ad87eb0b` | 0 |
| 4 | `f6ce5d9fc1f57ceb6a7de1c5ce5ec7e5c45767956175ad59e7429ba3d29504a1` | `4f9d8e6b94166843f6fe2f3d9782b3ccca7e33c8b68b40b2792417091756fe8a` | 0 |
| 5 | `11d6181e7819301e370721c6b3500bad2fa2c87e2270a9872c4c0df3343fdbd4` | `f9ed0f8e64357bd4f4e414514db3193fb76f749949518e1d02d621eaa6925a96` | 0 |
| 6 | `88ef0df3ad55e18c3ac914cfad4941113019714e3302bf4a662aff60dfb66c68` | `4a1e6751b21c3388c6349e6d31619c0f04548db8335a8b728eefc90b3f17a69c` | 0 |
| 7 | `f11a2ee4c27e83789d7959843fdd975da73868a8e99f58d724c0066aaa063c4d` | `a7b518514285c1653c76916c8e3fbadc9b4328b2f108bdb822d2ca1c4bd54b79` | 0 |
| 8 | `6ebe66c64dbc240566fe3be09ae96429fccf880e7403c0c2cea2e34360041f8c` | `2856b3850326f68eb151febac6c111e99e7a92055f486c8a1aa552eb0d3a9fa8` | 0 |
| 9 | `57236f16a0966cfd0868c6fc4b991376254794194db355f3e6ce60530dc7e066` | `59115113c1d9e862078961bb5550011725465ca05bd614c8b48779e216666e2e` | 56 |
| 10 | `02555f183006abffe63c210a835ba28d00cbb68ea01a1fc505c1a64ce397d781` | `765aaf0a7caed8714efa892833aa69fdeee066e122a13a855abaa910ff632022` | 56 |
| 11 | `e03958abb97642e77e2e772f0294315592326d69093949d6937a692f11bff337` | `4830e075f29b4ad1f5ac363bc1c4d4957969f499de3dcbd0213a7e0e2e13a9d5` | 46 |
| 12 | `f4fc23b54036f9ea922bac877f89fd186e6429e3a3fcf22bb527311aa1e45755` | `51cd69faa0a48d30376bcc0da9839dedc421a7298f057958bce117ce85e4144e` | 43 |
| 13 | `8167fea46daa779b73489a6693039c5c86202d3274c82befac36839668982cf3` | `7f17509c0355a227b74a0b4af5090ce8032ae2336e7e100c5df336174a2c64fa` | 43 |
| 14 | `855b2592e277358e1947210095b5c3711039ad2c7884e981fd1109c6ad858b94` | `7b8b2621c1bf0cb78cf924a281c0cf31334d5e0523ccf93f7c708f9e5edb33ef` | 43 |
| 15 | `890d02f678d9205903ceaa820931e45b6f1781333ed05009dbef45e71787561f` | `958ccd481d05e9bd657945d408509c4aa039b6bdb78aec0bc0242a7056ba437f` | 43 |
| 100000 | `620b9b4753404436293ad570649aece5ee311cf3632a9776e9bba38243896fa0` | `8b0fcdec94e83a0e0ee6bb9c0182a85a9217044dd86c3a98e95a95ed8283e97d` | 0 |

## Barrido del DDoS: script de Weka y PARADA 2 (2026-10-26)

**`src/ml/barrido_weka.py`.**
- Recibe el clasificador como parámetro (`j48`, `rf` o `part`) y lanza cada uno con las opciones por defecto de Weka 3.8.6, sin opciones del clasificador:
  ```
  java "-Duser.language=en" "-Duser.country=US" -Xmx4g -cp "C:\Program Files\Weka-3-8-6\weka.jar" <clase> -t <arff> -x 10 -s <seed> -v
  ```
- La salida va a `results/barrido/ddos_{full|n<N>}_{clf}_s{seed}.txt`, con un `.json` al lado con el comando exacto y el tiempo. Uso `ddos_full_…` en lugar de `ddos_nfull_…` para que coincida con el nombre del ARFF.
- Cada salida se valida por su contenido. El barrido es reanudable.
- Precision, recall y F1 por clase se calculan desde los recuentos de la matriz de confusión, no desde los valores impresos.
- Aborta si el total de instancias no coincide con el CSV de clave.
- Las métricas van a `results/barrido/metricas_{clf}.csv`.
- Para un clasificador distinto de J48, el barrido completo exige `--confirmado`.

**Desviación de la especificación: no hay línea "Scheme".** Weka por línea de comandos no imprime "Scheme" (eso es del Explorer) y, si no se le pasan opciones al clasificador, tampoco imprime "Options:". El `-S 1` de Random Forest no se puede verificar en su salida.
- Solución aplicada: las opciones efectivas se obtienen una vez por clasificador con `weka.core.Utils.toCommandLine(new <clase>())` vía `jshell` (JDK 17), se registran en la columna `opciones` y se comprueba que Random Forest incluye `-S 1`. No se pasa ninguna opción.
- Opciones obtenidas:
  - J48: `weka.classifiers.trees.J48 -C 0.25 -M 2`;
  - Random Forest: `weka.classifiers.trees.RandomForest -P 100 -I 100 -num-slots 1 -K 0 -M 1.0 -V 0.001 -S 1`;
  - PART: `weka.classifiers.rules.PART -C 0.25 -M 2`.

**Test** `src/ml/test_barrido_weka.py`, con una salida real de cada clasificador (n = 4, semilla 1, en `src/ml/fixtures_weka/`): la matriz de confusión se lee bien y el F1 calculado coincide con el impreso al redondear a 3 decimales. También comprueba métricas indefinidas (NaN), la validación por contenido y las rutas.

**PARADA 2:**

| Clasificador | n | Semilla | Matriz (BENIGN / DDoS reales) | F1 DDoS | Tiempo |
|---|---|---|---|---|---|
| J48 | full | 1 | 59.734 1 / 0 94.614 | 0,999995 | 6,6 s |
| J48 | 4 | 1 | 59.734 1 / 3 94.611 | 0,999979 | 6,9 s |
| Random Forest | 4 | 1 | 59.734 1 / 0 94.614 | 0,999995 | 125,4 s |
| PART | 4 | 1 | 59.734 1 / 3 94.611 | 0,999979 | 6,2 s |

- **J48 con full frente a la referencia del 05/10.** Mismo árbol (raíz `orig_bytes`; DDoS si 2 < `orig_bytes` ≤ 20; 3 hojas, tamaño 5) y mismos errores: 1 falso positivo y 0 falsos negativos. La hoja `orig_bytes > 20` pasa de 57.708 a 57.680 instancias por las 28 conexiones BENIGN excluidas (154.349 frente a 154.377).
- **J48 con n = 4.** Mismo árbol. 3 conexiones DDoS tienen `orig_bytes` ≤ 2 en sus 4 primeros paquetes (la petición de 20 bytes llega después) y caen en la hoja BENIGN: 3 falsos negativos y 1 falso positivo.
- **Estimación del barrido completo** (16 valores de n × 10 semillas = 160 ejecuciones, con el tiempo medido en n = 4; el tiempo real varía con n):
  - J48: unas 160 × 6,8 s ≈ **18 min**;
  - PART: unas 160 × 6,2 s ≈ **17 min**;
  - Random Forest: unas 160 × 125 s ≈ **5,6 h**. Usa `-num-slots 1` por defecto, sin paralelismo.
- No se ha lanzado nada más. El barrido completo empieza solo con J48, tras confirmación.

**PARADA 2 revisada: conforme.** Decisiones:
- **`service = other` se mantiene.** Con N ≥ 9, entre 43 y 56 conexiones BENIGN toman valores intermedios de `service` (`gssapi`, `gssapi,smb`) que no existen con el flujo completo, y se agrupan en `other`. `DOMINIO_SERVICE` no se amplía.
- **Opciones efectivas: aprobado.** La línea de comandos de Weka no imprime "Scheme" (ni "Options:" cuando no se pasan opciones al clasificador). Las opciones efectivas se obtienen una vez por clasificador con `weka.core.Utils.toCommandLine(new <clase>())` vía `jshell` y se registran en la columna `opciones` de `metricas_{clf}.csv`. Random Forest mantiene `-num-slots 1`, su valor por defecto; no se cambia.
- **Nombres `ddos_full_{clf}_s{seed}.txt`: conforme.**

## Barrido del DDoS: barrido completo de J48 (2026-10-26)

`python -m src.ml.barrido_weka j48`, con n = 1..15 y full y semillas 1..10, en el commit `125da8a`. Mientras corría no se ejecutó nada más.
- **Ejecuciones:** 160, todas válidas. Las 2 de la PARADA 2 (n = 4 y full con semilla 1) se reutilizan. `metricas_j48.csv` tiene 320 filas (160 × 2 clases).
- **Tiempo real total:** 1.319,5 s (**22,0 min**), de 15:21:00 a 15:42:59.
- **Tiempo de Weka por ejecución:** media 8,3 s, mínimo 5,4 s y máximo 20,0 s; 1.314,4 s en total en las 158 nuevas.

## Barrido del DDoS: análisis de J48, N* y árboles (2026-10-26)

`python -m src.ml.analisis_barrido j48` (secciones 6 y 7, commit `23ff3a7`) y `python -m src.ml.arboles_j48` (árbol con todos los datos, semilla 1). Salidas en `results/barrido/`.

**F1 de DDoS por n** (media ± desviación sobre 10 semillas, `resumen_f1_j48.csv`):

| n | F1 | Precisión | Recall |
|---|---|---|---|
| 1 | 0,954020 ± 0 | 0,912083 ± 0 | 1,000000 ± 0 |
| 2 | 0,999984 ± 0 | 0,999968 ± 0 | 1,000000 ± 0 |
| 3 | 0,976683 ± 0,000105 | 0,962291 ± 0,000227 | 0,991512 ± 0,000254 |
| 4 | 0,999979 ± 0 | 0,999989 ± 0 | 0,999968 ± 0 |
| 5-15 | entre 0,999967 y 1,000000 | | |
| full | 0,999995 ± 0 | 0,999989 ± 0 | 1,000000 ± 0 |

**N\*** (`n_minimo_j48.txt`). F1 medio con flujo completo: 0,999995, por encima del mínimo de 0,90.

| p | N* (media) | N* por semilla |
|---|---|---|
| 0,90 | 1 | 1 en las 10 semillas |
| **0,95 (principal)** | **1** | 1 en las 10 semillas |
| 0,99 | 4 | 4 en las 10 semillas |

**Árboles** (`arboles_j48.csv`):
- n = 4, 5, 6 y full: 3 hojas, separan por `orig_bytes`.
- n = 1: 21 hojas, raíz `orig_ip_bytes ≤ 52`.
- n = 2: 4 hojas (`orig_ip_bytes` y `duration`).
- n = 3: 155 hojas, sobre todo `duration`, con la caída de F1 a 0,977.

**Observación sobre n = 1 (pendiente de interpretación).** Con un solo paquete, el 98,8 % de las conexiones DDoS empiezan con un SYN de 52 bytes de IP. Entre las BENIGN TCP, el 49,7 % empiezan con 52 bytes y el 43,1 % con 60. El árbol separa por el tamaño del primer paquete, propio de la pila TCP de cada sistema operativo (SYN sin timestamps frente a SYN con timestamps), y no por un rasgo del ataque. Las 9.221 conexiones BENIGN con SYN de 52 bytes explican la precisión de 0,912. Con F1(full) ≈ 1, el umbral p = 0,95 se alcanza ya con esa separación.

**Duración hasta el paquete n** (`duracion.csv`, mediana / p90 en segundos):
- DDoS: n = 2, 0,000054 / 0,000141; n = 4, 0,0021 / 0,025; full, 6,57 / 11,52.
- BENIGN: n = 4, 0,031 / 0,20; full, 0,049 / 60,4.

## Cambio de diseño: conjunto principal sin `orig_ip_bytes` ni `resp_ip_bytes` (decidido por Marcos el 27/10)

**Decisión.** El conjunto principal de características pasa a ser el de las 10 anteriores **menos `orig_ip_bytes` y `resp_ip_bytes`**: 8 características más la clase (`proto`, `service`, `conn_state`, `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`). Se aplica a DDoS, SSH-Patator y Slowloris.

El barrido de J48 con 10 características (`results/barrido/`) se conserva tal cual como **análisis exploratorio**: no se modifica ni se borra. Motivo: con n = 1, la separación dependía del tamaño del SYN (`orig_ip_bytes`), propio de la pila TCP y no del ataque (apartado anterior).

**Configuración** (`src/ml/config_barrido.py`):
- `CARACTERISTICAS_EXCLUIDAS = ["orig_ip_bytes", "resp_ip_bytes"]`.
- `VARIANTES`:
  - `sin_ipbytes`, la principal (`VARIANTE_PRINCIPAL`): ARFF en `data/weka_sin_ipbytes/` y resultados en `results/barrido_sin_ipbytes/`;
  - `exploratoria_10car`: apunta a lo ya existente (`data/weka/` y `results/barrido/`).
- `barrido_weka.py`, `analisis_barrido.py` y `arboles_j48.py` aceptan `--variante`, con `sin_ipbytes` por defecto. Los CSV de clave son comunes a las dos variantes (`data/weka/ddos_*_clave.csv`), porque las filas no cambian.

**ARFF derivados con Weka, no con código propio** (`src/ml/variantes.py`), a partir de los ARFF ya validados. `RemoveByName` existe en Weka 3.8.6:
```
java -Duser.language=en -Duser.country=US -cp "C:\Program Files\Weka-3-8-6\weka.jar" weka.filters.unsupervised.attribute.RemoveByName -E ^(orig_ip_bytes|resp_ip_bytes)$ -i data\weka\ddos_n{n}.arff -o data\weka_sin_ipbytes\ddos_n{n}.arff
```
La línea `@relation` del resultado registra el filtro aplicado (`ddos-weka.filters.unsupervised.attribute.Remove-R8,10-…RemoveByName-E^(orig_ip_bytes|resp_ip_bytes)$`): quita las posiciones 8 y 10 de las 10 características.

**Comprobaciones** en los 17 ARFF (n = 1..15, full y 100.000); todas superadas:
- a) 8 atributos más la clase; no aparecen `orig_ip_bytes` ni `resp_ip_bytes`; sí aparecen `orig_bytes` y `resp_bytes`.
- b) 154.349 instancias (94.614 DDoS y 59.735 BENIGN).
- c) Mismo orden y misma clase fila a fila que el CSV de clave, y mismos valores que el ARFF original en los 8 atributos conservados.
- d) Los derivados de full y n = 100.000 son idénticos byte a byte.

El filtro tarda unos 41 s en los 17 ficheros. Test: `src/ml/test_variantes.py` (Weka real sobre un ARFF sintético). Con Java 17, Weka sigue imprimiendo en stderr la `InaccessibleObjectException` inocua del gestor de paquetes; `variantes.py` la ignora y trata cualquier otra excepción como fallo.

| ARFF derivado | SHA-256 |
|---|---|
| `data/weka_sin_ipbytes/ddos_full.arff` | `649de91d962ac3be33cba02879869d222e3e4084017330a5104eccfb27c35532` |
| `data/weka_sin_ipbytes/ddos_n1.arff` | `8a43d2faefbec36c5502ede6338a8bb77c36760ba8c36103001705848f132da8` |
| `data/weka_sin_ipbytes/ddos_n2.arff` | `aba6a93ec95f63e6f57ac774ff122a80a108dd6546c57b3e242880452158e3ee` |
| `data/weka_sin_ipbytes/ddos_n3.arff` | `6213f71f6f861a7bab2f63bcf4f18c33c850739d6d5592abfa5cc1e965c8f9e8` |
| `data/weka_sin_ipbytes/ddos_n4.arff` | `5d6fb839431c79cbc6163c7f6022f9ba0271ac81b43ad6b419b6278addd20723` |
| `data/weka_sin_ipbytes/ddos_n5.arff` | `f1dd82a81b4785905699a5eef05c6fd3b452a587dacfc430ab045b52a8cd4ad1` |
| `data/weka_sin_ipbytes/ddos_n6.arff` | `4202b6c5396074e6984f4822984ba6d8a8658242bc1c7fafca1922c40e61a9a0` |
| `data/weka_sin_ipbytes/ddos_n7.arff` | `9dcf195d05b7f15e587576525fa6b37ecddd6350611a1eaffb9b5fed9a7e9eeb` |
| `data/weka_sin_ipbytes/ddos_n8.arff` | `588b96814407ac184184264c7f74064aac90e3d053240f00e9bb990690d13663` |
| `data/weka_sin_ipbytes/ddos_n9.arff` | `3ef94fd850a57b2c84b6ff5123d16eb4f91a11b1d5107d804e6b75ff111a2313` |
| `data/weka_sin_ipbytes/ddos_n10.arff` | `c8ff270e600c79403f975dbe981ef1322a9b93ee7b3ac0b74388772adc3d32bb` |
| `data/weka_sin_ipbytes/ddos_n11.arff` | `2c0a3f4f6c35b67b2f0f7f811898b3369c18ddb7a9e46fd7f210ef32b68d5f5a` |
| `data/weka_sin_ipbytes/ddos_n12.arff` | `4e8141d1d20af210e19e6efbe711a5a22636c0d01e4dc2e54f1acc33e76ed8e7` |
| `data/weka_sin_ipbytes/ddos_n13.arff` | `c3af632ceef700247fb2c6f8e74672b256b8527aadff0a1537b37e8008c0f379` |
| `data/weka_sin_ipbytes/ddos_n14.arff` | `4a32347abcc4e4d07d2dc72efeaba71a930253344757824000293c336b71f493` |
| `data/weka_sin_ipbytes/ddos_n15.arff` | `79417d7fae2365e2f1ff00dcdfda2d73b74d2ac493a3d02583a2f103f337a465` |
| `data/weka_sin_ipbytes/ddos_n100000.arff` | `649de91d962ac3be33cba02879869d222e3e4084017330a5104eccfb27c35532` |

## Barrido J48 con la variante principal sin_ipbytes (2026-10-27)

`python -m src.ml.barrido_weka j48 --variante sin_ipbytes` (commit `5c40911`); n = 1..15 y full, semillas 1..10. Mientras corría no se ejecutó nada más.
- **Ejecuciones:** 160, todas válidas.
- **Tiempo real total:** 985,7 s (**16,4 min**), de 11:39:16 a 11:55:42.
- **Tiempo de Weka por ejecución:** media 6,1 s, entre 4,2 y 12,7 s.
- El barrido exploratorio de 10 características (`results/barrido/`) no se ha modificado.

**F1, precisión y recall de DDoS** (media ± desviación sobre 10 semillas, `results/barrido_sin_ipbytes/resumen_f1_j48.csv`):

| n | F1 | Precisión | Recall |
|---|---|---|---|
| 1 | 0,912804 ± 0,000000 | 0,839595 ± 0,000000 | 1,000000 ± 0,000000 |
| 2 | 0,999883 ± 0,000006 | 0,999766 ± 0,000012 | 1,000000 ± 0,000000 |
| 3 | 0,959328 ± 0,000150 | 0,959950 ± 0,000930 | 0,958708 ± 0,000979 |
| 4 | 0,999979 ± 0,000000 | 0,999989 ± 0,000000 | 0,999968 ± 0,000000 |
| 5 | 0,999995 ± 0,000000 | 0,999989 ± 0,000000 | 1,000000 ± 0,000000 |
| 6 | 0,999995 ± 0,000000 | 0,999989 ± 0,000000 | 1,000000 ± 0,000000 |
| 7 | 0,999995 ± 0,000000 | 1,000000 ± 0,000000 | 0,999989 ± 0,000000 |
| 8 | 1,000000 ± 0,000000 | 1,000000 ± 0,000000 | 1,000000 ± 0,000000 |
| 9 | 0,999962 ± 0,000007 | 0,999957 ± 0,000014 | 0,999968 ± 0,000000 |
| 10 | 0,999961 ± 0,000003 | 0,999953 ± 0,000005 | 0,999968 ± 0,000000 |
| 11 | 0,999971 ± 0,000003 | 0,999964 ± 0,000005 | 0,999979 ± 0,000000 |
| 12 | 0,999995 ± 0,000000 | 1,000000 ± 0,000000 | 0,999989 ± 0,000000 |
| 13 | 0,999997 ± 0,000003 | 1,000000 ± 0,000000 | 0,999995 ± 0,000006 |
| 14 | 1,000000 ± 0,000000 | 1,000000 ± 0,000000 | 1,000000 ± 0,000000 |
| 15 | 0,999995 ± 0,000000 | 0,999989 ± 0,000000 | 1,000000 ± 0,000000 |
| full | 0,999995 ± 0,000000 | 0,999989 ± 0,000000 | 1,000000 ± 0,000000 |

**N\*** (F1(full) = 0,999995, por encima de 0,90). Coincide en las 10 semillas para los tres umbrales.

| p | N* (media) | N* por semilla |
|---|---|---|
| 0,9 | 1 | 1:10 |
| 0,95 (principal) | 2 | 2:10 |
| 0,99 | 4 | 4:10 |

**Árboles J48** (todos los datos, semilla 1; `results/barrido_sin_ipbytes/arboles_j48.csv`):

| n | Raíz | Atributos usados (nodos) | Hojas |
|---|---|---|---|
| 1 | `proto` | conn_state:1, orig_pkts:1, proto:1 | 18 |
| 2 | `duration` | conn_state:1, duration:1, resp_bytes:1, resp_pkts:1 | 17 |
| 3 | `orig_bytes` | duration:36, orig_bytes:5, conn_state:3, service:1 | 101 |
| 4 | `orig_bytes` | orig_bytes:2 | 3 |
| 5 | `orig_bytes` | orig_bytes:2 | 3 |
| 6 | `orig_bytes` | orig_bytes:2 | 3 |
| 7 | `resp_bytes` | orig_bytes:2, resp_bytes:2 | 5 |
| 8 | `resp_bytes` | orig_bytes:2, resp_bytes:2 | 5 |
| 9 | `resp_bytes` | resp_bytes:2, orig_pkts:1 | 4 |
| 10 | `resp_bytes` | resp_bytes:3, orig_pkts:2, orig_bytes:1 | 7 |
| 11 | `resp_bytes` | conn_state:1, orig_bytes:1, resp_bytes:1 | 16 |
| 12 | `resp_bytes` | conn_state:1, resp_bytes:1 | 15 |
| 13 | `resp_bytes` | resp_bytes:2 | 3 |
| 14 | `resp_bytes` | resp_bytes:2 | 3 |
| 15 | `resp_bytes` | resp_bytes:2 | 3 |
| full | `orig_bytes` | orig_bytes:2 | 3 |

**Comparación con el barrido exploratorio de 10 características (J48):**

| | 10 características (exploratorio) | 8 características (sin_ipbytes) |
|---|---|---|
| N*0,9 | 1 | 1 |
| N*0,95 | 1 | 2 |
| N*0,99 | 4 | 4 |
| F1 DDoS, n = 1 | 0,954020 | 0,912804 |
| F1 DDoS, n = 2 | 0,999984 | 0,999883 |
| F1 DDoS, n = 3 | 0,976683 | 0,959328 |
| F1 DDoS, n = 4 | 0,999979 | 0,999979 |
| F1 DDoS, n = full | 0,999995 | 0,999995 |

**Observaciones (pendientes de interpretación):**
- n = 1: sin el tamaño del SYN, el árbol clasifica como DDoS toda conexión TCP en estado `S0` (un SYN sin respuesta todavía). F1 = 0,913 con precisión 0,840. Basta para N*₀,₉₀ = 1, porque todo el DDoS es TCP y el 61 % de las instancias son DDoS.
- n = 2: la raíz es `duration ≤ 0,0075 s` (SYN → SYN-ACK en menos de 7,5 ms, con `conn_state = S1`). Es decir, el tiempo de respuesta del servidor víctima.
- n = 3: el F1 baja a 0,959 (curva no monótona), con un árbol de 101 hojas sobre `duration`.
- A partir de n = 4, mismo árbol que con flujo completo (`orig_bytes`, la petición de 20 bytes de LOIC).

## Apartado 1: qué detecta el modelo. Prerregistro (2026-11-03, antes de ejecutar ningún modelo)

**Cambio de plan (tutor, 03/11).** No se lanzan PART ni RF. El objetivo pasa a ser comprobar **qué detecta el modelo**. Se usan herramientas existentes (Weka, tshark, Zeek, p0f); el código propio solo orquesta y analiza. Lo anterior queda como está. El paso 3b queda sin terminar: sus 340 salidas de ZeroR y OneR están en `results/` y `interpretacion_3b.py` no se ha ejecutado.

**Prerregistro** (constantes en `src/ml/config_barrido.py`; este commit es anterior a cualquier ejecución):

- **Métrica principal:** MCC de la clase DDoS. Además se informa del F1 de DDoS y de BENIGN, la precisión, la exhaustividad y la matriz de confusión. Si el MCC no está definido (por ejemplo, con ZeroR), vale 0.
- **N\*:** menor N de la rejilla tal que, para ese N y todos los mayores:
  1. límite inferior del IC95 del MCC del modelo de solo comportamiento ≥ τ = 0,90, y
  2. límite superior del IC95 del MCC del modelo de solo contexto < 0,10.
- **IC95:** t de remuestreo corregida (Nadeau y Bengio 2003) sobre los 100 pliegues de la validación cruzada 10×10: var_corr = s² · (1/100 + 1/9), t de Student con 99 grados de libertad.
- **Conjuntos de atributos** (filtro `RemoveByName` de Weka sobre los ARFF ya validados):
  - `comportamiento`: `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`;
  - `contexto_8`: `proto`, `service`, `conn_state`, `duration`;
  - `contexto_10`: `contexto_8` + `orig_ip_bytes`, `resp_ip_bytes`;
  - `todo_8` (= `sin_ipbytes`) y `todo_10` (= `exploratoria_10car`), ya existentes.

**Dos precisiones que la decisión del tutor no fijaba, registradas aquí antes de ver ningún resultado (a confirmar por Marcos):**
- "Modelo de solo contexto" en el criterio de N\*: se usa `contexto_8`, porque el conjunto principal es el de 8 características. `contexto_10` se informa como secundario.
- La rejilla del criterio es N = 1..15. `full` se informa, pero no entra en "ese N y todos los mayores".

### a) Petición de LOIC y b) benigno equiparable (`src/apartado1/peticion_loic.py`)

**a)** tshark sobre el pcap completo `ddos_ventana` (47,5 s). Comando y tablas en `results/apartado1/resumen_a.txt`.
- Las 94.614 conexiones DDoS envían en su primer paquete con datos **la misma carga, de exactamente 20 bytes (100 %)**: `GET / HTTP/1.0\r\n\r\n\r\n` (hex `474554202f20485454502f312e300d0a0d0a0d0a`).
- `http.log` de Zeek (la misma ejecución que el conn.log de referencia, copiado a `data/zeek/ddos_ventana_http.log`):
  - 94.072 transacciones (99,43 %) con método `GET`, URI `/`, sin `host` ni `user_agent`;
  - 542 (0,57 %) sin método ni URI, aunque su carga es la misma. Coinciden con las 542 conexiones DDoS que tenían `service` vacío.
  - `version` figura como `1.1` en todas, aunque la petición es 1.0. Probablemente Zeek la sobrescribe con la de la respuesta del servidor (sin confirmar).

**b)** 11 conexiones BENIGN de `172.16.0.1` a `192.168.10.50:80`, todas en `benigno_1130_1330`; **ninguna con `orig_bytes` = 20**. Distribución de `orig_bytes`: 0 (4), 703 (4), 1159, 1387 y 1396. Listado en `results/apartado1/b_benigno_equiparable.csv`.

### d) Hipótesis del retardo y huella (`src/apartado1/retardo_huella.py`)

**N = 2, `duration` en segundos:**

| Grupo | Conexiones | p10 | p50 | p90 |
|---|---|---|---|---|
| DDoS | 94.614 | 0,000016 | 0,000054 | 0,000141 |
| BENIGN (todas) | 59.735 | 0,000001 | 0,000050 | 0,095511 |
| BENIGN destino 192.168.10.0/24 | 41.060 | 0,000001 | 0,000004 | 0,060508 |
| BENIGN destino externo | 18.675 | 0,019764 | 0,036751 | 0,187624 |
| BENIGN destino 192.168.10.50:80 | 11 | 0,000095 | 0,000130 | 0,000139 |

El web legítimo hacia el mismo servidor tiene el mismo orden de retardo que el DDoS. `duration` con N = 2 distingue destinos cercanos de lejanos, no el ataque.

**p0f 3.09b** (instalado en WSL con `apt-get install p0f`) sobre los SYN de los dos pcaps: 114.179 registros; 959 no corresponden a conexiones de L; 112.463 de las 154.349 conexiones de L tienen registro (94.614 DDoS y 17.849 BENIGN). El resto de BENIGN es sobre todo UDP, sin SYN. El tamaño del SYN sale del `raw_sig` de cada registro.

| Sistema operativo (p0f) | SYN 52 bytes | SYN otros | BENIGN | DDoS |
|---|---|---|---|---|
| Windows 7 or 8 | 103.684 | 0 | 9.070 | 94.614 |
| Windows NT kernel 5.x | 25 | 0 | 25 | 0 |
| Linux 3.11 and newer | 0 | 7.928 | 7.928 | 0 |
| Mac OS X 10.x | 0 | 825 | 825 | 0 |
| ??? | 0 | 1 | 1 | 0 |

**Todo el DDoS es Windows 7 or 8 con SYN de 52 bytes**, y 52 bytes solo aparece con Windows. El tamaño del SYN (`orig_ip_bytes` con N = 1) es una huella del sistema operativo: separa el DDoS de las máquinas Linux y Mac, pero no de las 9.095 conexiones benignas desde Windows.

### e) Partición temporal (`src/apartado1/particion_temporal.py`)

J48 por defecto con `-t` (primera mitad) y `-T` (segunda), para los 5 conjuntos y N = 1..15 y `full`. Una sola partición, sin IC. Tabla completa en `results/apartado1/resumen_e.txt`. Tiempo: 77,5 s.

Cortes: `ddos_ventana` en 1499454360 (punto medio de la ventana del ataque) y `benigno_1130_1330` en 1499441397,303844 (punto medio del bloque).

| pcap | Mitad | BENIGN | DDoS |
|---|---|---|---|
| `benigno_1130_1330` | entrenamiento | 25.892 | 0 |
| `benigno_1130_1330` | prueba | 11.610 | 0 |
| `ddos_ventana` | entrenamiento | 9.704 | 45.400 |
| `ddos_ventana` | prueba | 12.529 | 49.214 |

Total: 80.996 de entrenamiento y 73.353 de prueba.

| N | comportamiento | contexto_8 | contexto_10 | todo_8 | todo_10 |
|---|---|---|---|---|---|
| 1 | 0,0000 | 0,7831 | 0,8734 | 0,7835 | 0,8744 |
| 2 | 0,8039 | 0,9985 | 1,0000 | 0,9998 | 1,0000 |
| 3 | 0,7887 | 0,8916 | 0,9327 | 0,8916 | 0,9328 |
| 4 | 0,9999 | 0,9702 | 0,9998 | 0,9999 | 0,9999 |
| 5 | 1,0000 | 0,9796 | 0,9999 | 1,0000 | 1,0000 |
| 6 | 1,0000 | 0,9199 | 0,9999 | 1,0000 | 1,0000 |
| 10 | 0,9998 | 0,9973 | 0,9998 | 0,9998 | 0,9998 |
| 15 | 1,0000 | 0,9997 | 1,0000 | 1,0000 | 1,0000 |
| `full` | 1,0000 | 0,9992 | 0,9999 | 1,0000 | 1,0000 |

(MCC de DDoS.) El modelo de solo contexto no se queda cerca de cero en ningún N: desde N = 2 su MCC es de al menos 0,89. Con N = 1, comportamiento clasifica todo como DDoS (MCC 0).

### f) Origen del ataque (`src/apartado1/origen_ataque.py`)

Conexiones con `id.orig_h` = 172.16.0.1 en la ventana del DDoS y en los 1.800 s anteriores y posteriores, según el `ts` de inicio de Zeek. `ddos_ventana` solo cubre 360 s antes y 536 s después, así que los márgenes completos salen de un log aparte: Zeek sobre `Friday-WorkingHours.pcap` con `-f 'host 172.16.0.1'` (`data/apartado1/friday_172_16_0_1_conn.log`), etiquetado con las mismas reglas. Los `conn.log` de referencia no se tocan. En el intervalo que cubre `ddos_ventana`, los recuentos de los dos logs coinciden. Tiempo: Zeek 633,4 s, compartiendo la máquina con el Experimenter; total 637,4 s.

| Tramo | Proto | Destino | Puerto | Etiqueta | Conexiones | Primera (hora local) | Última (hora local) |
|---|---|---|---|---|---|---|---|
| Antes | | | | | 0 | | |
| Ventana | tcp | 192.168.10.50 | 80 | DDoS | 94.614 | 15:56:31,8 | 16:15:59,8 |
| Después | tcp | 192.168.10.50 | 80 | EXCLUIDO/`contiguo` | 1.069 | 16:16:00,3 | 16:16:10,6 |
| Después | icmp | 192.168.10.5, .8, .9, .14, .15 | 1 | EXCLUIDO/`bot_icmp` | 75 (15 a cada una) | 16:16:27,4 | 16:44:50,5 |

- No hay tráfico de 172.16.0.1 hacia 192.168.10.50 que no sea TCP/80. Fuera de ese patrón solo están las 75 ICMP a las víctimas del Bot.
- Ninguna conexión de 172.16.0.1 hacia 192.168.10.50 tiene etiqueta BENIGN en la ventana ni en los márgenes. 172.16.0.1 no aparece nunca como respondedor en estos tramos.
- Las 94.614 conexiones DDoS están en L; ninguna de las de los márgenes lo está.
- La última conexión de 172.16.0.1 antes de la ventana empieza 1.926,7 s antes de su inicio, 126,7 s antes del margen. Esas últimas van a 192.168.10.50 en puertos 445, 2000 y 5060, con etiqueta BENIGN, y son compatibles con el PortScan que documenta el CIC. Ningún pcap del barrido cubre esa hora, así que no entran en L.

**Corrección de la entrada del 28/09.** Allí se dice que el patrón del ataque sigue hasta las 16:24:40, 8 minutos después del fin documentado. Es incorrecto: en `data/zeek/ddos_ventana_conn.log` y en el log del viernes completo, la última conexión del patrón empieza a las 16:16:10,646 y termina 12,2 s después de las 16:16:00. Las 1.069 conexiones `contiguo` caben en esos 10,6 s. Las 16:24:40 están cerca del final del pcap `ddos_ventana` (16:24:56), que no es el final del ataque. Las etiquetas y los recuentos no cambian, porque el margen de 1.800 s ya las cubre. El error viene de asignar a las 1.069 el rango de las 1.094 conexiones posteriores a la ventana: las 16:24:40 son la hora de la última de las 25 ICMP que contiene `ddos_ventana`, y ese dato sí es correcto. Las entradas antiguas no se reescriben: llevan una nota al lado (líneas 301, 311, 313, 320, 346 y 483). `src/labeling/test_label_conn.py` y el docstring de `label_ddos` sí se corrigen.

### c) Modelos por N (`src/apartado1/modelos_por_n.py`)

Experimenter de Weka, validación cruzada 10×10, J48 por defecto sobre los 5 conjuntos, y referencias en cada N. Tabla completa, con IC95, F1, precisión, exhaustividad y matriz del run 1, en `results/apartado1/resumen_c.txt`. Tiempo: ejecución 4.982,6 s (J48 4.226,9 s, DecisionStump 519,3 s, ZeroR 233,6 s), análisis 5,7 s. El Experimenter compartió la máquina con el Zeek del apartado f durante unos 10 minutos.

**Comprobación:** el F1 medio de DDoS con J48 + `todo_8` difiere como máximo 0,000003 (N = 1) del de `results/barrido_sin_ipbytes/`. Ningún N supera 0,001.

MCC medio de DDoS:

| N | comportamiento | contexto_8 | contexto_10 | todo_8 | todo_10 | ZeroR | DecisionStump | proto = tcp |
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
| `full` | 1,0000 | 0,9996 | 0,9999 | 1,0000 | 1,0000 | 0,0000 | 0,9956 | 0,7592 |

**N\* = no definido**, con `contexto_8` (principal) y con `contexto_10` (secundario):

- El modelo de solo contexto no baja de 0,10 en ningún N: el límite superior de su IC95 va de 0,7638 a 0,9998 con `contexto_8` y de 0,8814 a 1,0000 con `contexto_10`. Esta condición falla en N = 1..15.
- La condición de comportamiento se cumple sola desde N = 4 (límite inferior ≥ 0,9995 en N = 4..15) y falla en N = 1, 2 y 3 (0,0000, 0,7802 y 0,7670).
- Las dos precisiones del prerregistro no cambian el resultado: el N\* no está definido con ninguno de los dos conjuntos de contexto, y en `full` el contexto sigue en 0,9996 y 0,9999.

Con N = 1, comportamiento clasifica todo como DDoS, igual que ZeroR. También con N = 1, `contexto_8` (0,7607) queda casi igual que la regla `proto = tcp` (0,7592).

**Frente a la partición temporal (e):** la diferencia de MCC con la validación cruzada no supera 0,023 en ningún caso. La mayor bajada es de `contexto_8` con N = 6 (0,9424 → 0,9199). La partición temporal no hace caer ningún conjunto.

## 2026-11-04 — Fase 2: imágenes Docker del laboratorio

Dos imágenes para el escenario de GNS3, en `lab/` (commits ccbb4f2 y 9311b9b): `lab-router:1` (Alpine con `iproute2`, `tcpdump`, `python3` y `samba-client`) y `lab-nginx:1` (nginx que sirve el sitio fijo de `lab/nginx/site/`, el mismo en la fase 2 y en la 3). Se construyeron una sola vez, el 04/11, con Docker 29.8.0.

**Versiones reales dentro de `lab-router:1`** (salida de `ip -V && tcpdump --version && python3 --version`):

| Programa | Versión |
|---|---|
| iproute2 | 6.9.0 |
| tcpdump | 4.99.4 |
| libpcap | 1.10.4 (con TPACKET_V3) |
| OpenSSL | 3.3.7 (7 abr 2026) |
| Python | 3.12.13 |

**Bases fijadas con digest en los `FROM`:**

- `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc`
- `nginx:alpine@sha256:785835ea65db4bba6f021acc0f3be91b0fef76a53fe41f8588c6698d2aed0606`

**Identificadores de imagen:** `lab-router:1` = `f3f0061c1f1c` (120 MB); `lab-nginx:1` = `a650021c91f8` (93,6 MB). El sitio de `lab-nginx:1` es idéntico byte a byte (sha256) al de `lab/nginx/site/`.

**Fichero de referencia:** `prueba_fase1/lab-images-1.tar`, creado con `docker save lab-router:1 lab-nginx:1`. 57.995.776 bytes. SHA-256: `83341b4e7bbad1678098556130fe7e68c33788bd55106ba0a995339127ed7201`. Contiene las dos imágenes (los digests del índice del tar son los de arriba). No está en git (`*.tar` en `.gitignore`).

**Motivo.** Fijar el digest de la base no basta: `apk add` sin versiones y la etiqueta móvil `nginx:alpine` pueden dar otras versiones al reconstruir. La reproducibilidad la da el tar, no el Dockerfile. Las imágenes no se reconstruyen entre la fase 2 y la 3.

**Finales de línea.** Con `core.autocrlf=true` un clon nuevo en Windows dejaría los ficheros de `lab/` en CRLF, lo que cambiaría el tamaño de las páginas y `resp_bytes`. `.gitattributes` fuerza LF en `lab/**` (los 9 ficheros están en LF).

**Carga en la GNS3 VM:** se copia el tar a la VM, se comprueba su SHA-256 y se ejecuta `docker load -i lab-images-1.tar`. No se reconstruye con `docker build`.

## 2026-11-04 — Fase 2: descartada la automatización de LOIC por IRC

Para fijar con precisión el minuto 2 y el minuto 10 de cada ejecución se
había propuesto un servidor IRC (ngircd) para controlar LOIC en modo
hivemind (su único modo sin interfaz gráfica, según su propio README; no
admite objetivo, puerto ni arranque/parada por línea de comandos fuera de
IRC). Se descartó: es software de coordinación de un ataque DDoS, y eso no
se construye aunque el laboratorio esté aislado y el servidor atacado sea
el propio del TFG. El commit del servidor IRC (4b87715) se revirtió.

Decisión de Dirección (04/11): LOIC se arranca y se para a mano en cada
una de las 11 ejecuciones (3 piloto + 8 definitivas), con una alarma a los
2 y los 10 minutos como aviso. El registro de cada ejecución anota la hora
REAL de inicio y fin del ataque, no la teórica (2:00/10:00): el etiquetado
se hace contra esa hora real, con los márgenes "contiguo"/"sin_datos" ya
previstos para las conexiones del atacante fuera de ventana o sin datos.

## 2026-11-07 — Fase 2: causa del MCC alto en N=3 y corrección del método de evaluación (decisión de Dirección)

**Causa comprobada.** Con N=3 (handshake completo), duration ≈ retardo de netem de la interfaz del cliente (mediana de la diferencia: 1,1 ms tanto en W1/eth0 como en W2/eth1, sobre piloto_v4_n3_conn.log). Con N=2 no hay netem en el camino (la captura es en el servidor, antes de que el retardo del cliente se refleje en el handshake visto desde ahí) y el MCC es 0. No es congestión del servidor ni un patrón propio de LOIC.

**Es memorización dentro de una sola ejecución.** La validación cruzada aleatoria mezcla conexiones del mismo minuto (mismo retardo de netem fijado esa ejecución), y el árbol aprende "este retardo = este nodo atacante/legítimo" en vez de una señal de ataque genuina. El control de contexto NUNCA debe evaluarse con CV dentro de una sola ejecución: hay que dejar una ejecución entera fuera (leave-one-execution-out).

**Correcciones antes de seguir:**
1. Cada ejecución usa una semilla de netem distinta, fijada de antemano y anotada en el registro antes de ejecutar (prerregistro, no post-hoc). piloto_v4 se queda con semilla 42. piloto_v5 usará 1001, piloto_v6 usará 1002.
2. El atacante alterna entre W1 y W2 entre ejecuciones (ya decidido en fase 0, se refuerza aquí): piloto_v4 = W2 atacante; piloto_v5 = W1 atacante; piloto_v6 = W2 atacante.
3. El control de contexto se evalúa con leave-one-execution-out sobre el conjunto de ejecuciones disponibles (v4, v5, v6), nunca con CV dentro de una ejecución.

**Siguiente paso:** ejecutar piloto_v5 y piloto_v6, y repetir el control de contexto sobre v4+v5+v6 con leave-one-execution-out, para N=1–15 y flujo completo, con contexto = proto, service, conn_state y duration con N = mín(N,3). La propuesta mín(N,3) sigue pendiente de confirmación del tutor, sin rebajar a N=2.

## 2026-11-07 — Fase 2: regla de ventana real por conexión del atacante (sustituye a la hora anotada manualmente)

Causa de la alarma en piloto_v6: no es cola de LOIC, es desfase del clic manual. El inicio/fin real del ataque no coincide exactamente con la hora anotada a mano (que solo tiene precisión de minuto, más el tiempo de reacción de pulsar el botón): en piloto_v6 el inicio real llega 9 s después de lo anotado, en piloto_v4 4 s.

**Regla nueva:** inicio_real = timestamp de la primera conexión del nodo atacante al servidor en la captura; fin_real = timestamp de la última conexión del nodo atacante al servidor en la captura. Ambos salen de los datos, no de la hora anotada a mano.

**Consecuencia en el etiquetado:** todas las conexiones del nodo atacante dentro de [inicio_real, fin_real] (por esta definición, todas las que hay) son clase "ataque" (salvo "sin_datos"). La categoría "excluido_contiguo" queda vacía en la práctica, porque por construcción no hay conexiones del atacante fuera de esa ventana.

**La hora anotada a mano se conserva** como comprobación de montaje, no como frontera de etiquetado: si la ventana real (de la captura) y la anotada difieren en más de 30 s, hay que revisar esa ejecución antes de usarla.

Se reetiquetan piloto_v4, piloto_v5 y piloto_v6 con esta regla antes de seguir con el control de contexto.

## 2026-11-07 — Fase 2: control de contexto de los pilotos (leave-one-execution-out). PILOTO SUPERADO

Método: contexto_8 con mín(N,3), J48 por defecto, entrenamiento con las otras dos ejecuciones (muestreo 1:1, semilla 42), test con todas las filas de la ejecución dejada fuera. MCC no definido (modelo de una sola clase) = 0, según el prerregistro.

MCC por pliegue (ejecución dejada fuera):
- N=1: v4 no definido, v5 no definido, v6 no definido (= 0).
- N=2: v4 0,006; v5 -0,003; v6 no definido (= 0).
- N=3 (vale para N=3..15 y flujo completo): v4 0,152; v5 0,025; v6 0,023.
En N=3: media 0,067, desviación típica 0,074, límite superior del IC95 (t(2)) 0,25.

Diferencia media de retardo de netem (atacante − legítimo) dentro de la ventana real, 8 sorteos por interfaz: v4 −15,00 ms (atacante W2: 39,62 ms; legítimo W1: 54,62 ms); v5 +31,25 ms (atacante W1: 82,50 ms; legítimo W2: 51,25 ms); v6 −14,75 ms (atacante W2: 62,62 ms; legítimo W1: 77,38 ms). El signo cambia entre ejecuciones: no hay un sesgo sistemático atacante/legítimo.

Decisión de Dirección (07/11): el 0,152 de v4 con N=3 no invalida el control. Con 3 ejecuciones el IC95 es demasiado ancho; dos de tres pliegues dan ~0,02, no hay indicio de fuga sistemática, y la diferencia entre duration y el retardo de netem con N=3 es igual en las dos clases (1,1 ms). Piloto superado.

Cambios antes de las ejecuciones definitivas:
- netem se re-sortea cada 15 s en lugar de cada 60 s (48 sorteos por nodo y ejecución de 12 min), para reducir la variabilidad por azar del MCC de contexto y estrechar el IC.
- El muestreo 1:1 (semilla fija) se aplica también al conjunto de prueba del control, no solo al de entrenamiento.

## 2026-11-07 — Fase 2: corrección del control de contexto de los pilotos (test 1:1)

La entrada anterior ("PILOTO SUPERADO") usaba MCC calculado sobre el test sin muestrear (~96 % ataque). Con la regla fijada (muestreo 1:1 también en el test), los MCC de N=3 son: v4 0,446; v5 0,041; v6 0,069 (media 0,185, desviación típica 0,226). N=2: 0,013 / 0,002 / no definido (= 0). N=1: no definido en los tres (= 0). El MCC de v4 con N=3 (0,446) supera el límite de 0,10 de los pilotos. Pendiente de decisión de Dirección: si el piloto se da por superado o no.

## 2026-11-07 — Fase 2: regla del piloto y plan de repetición (decisión de Dirección)

Corrección asumida: la decisión de dar el piloto por superado se tomó con MCC sobre test sin muestrear. Con test 1:1 (regla fijada), v4 con N=3 da 0,446; el piloto NO está superado.

Regla del piloto (fijada antes de ejecutar): con N=3 y test 1:1, el piloto se supera si la media del MCC de contexto en las 3 ejecuciones es < 0,10 y ninguna supera 0,30. Si no se cumple, no se repite: se busca la fuga sistemática.

Configuración de las ejecuciones nuevas: piloto_v7, piloto_v8, piloto_v9; netem re-sorteado cada 15 s (48 sorteos por nodo y ejecución); semillas 1003, 1004, 1005; atacante v7 = W1, v8 = W2, v9 = W1; horas del registro con segundos; ventana real = primera y última conexión del atacante en la captura (la hora anotada es solo comprobación, alarma a 30 s).

Evaluación: leave-one-execution-out solo entre v7, v8 y v9 (entrenamiento 1:1, test 1:1, semilla 42). v4–v6 quedan como evidencia del cambio a 15 s, fuera de la evaluación. Se informa por pliegue el MCC con TPR/TNR para N = 1, 2 y 3.

## 2026-11-07 — Fase 2: justificación del netem a 15 s y luz verde a v7–v9

Simulación sin fuga (CART como aproximación a J48, 1.500 repeticiones): con netem cada 60 s, el MCC de contexto por azar tiene desviación típica 0,19 y P(MCC >= 0,446) ≈ 0,9 % por ejecución; con netem cada 15 s, desviación 0,06 y P95 0,09. Conclusión: el 0,446 de v4 es raro pero posible por azar, y con 15 s el piloto v7–v9 distingue de forma fiable una fuga sistemática del azar.

La diferencia media de retardo atacante − legítimo (v4 −15,00 ms, v5 +31,25 ms, v6 −14,75 ms) no es el estadístico adecuado: J48 aprende intervalos de duration alrededor de cada retardo sorteado y el MCC de prueba depende de dónde caen los retardos concretos de cada ejecución.

Diagnóstico de v4 (fuera v4, N=3, 1:1): árbol J48 de 39 hojas, umbrales de duration entre 0,02 y 0,10 s. Medianas de duration en v4: ataque 0,031 s, legítimo 0,048 s (diferencia 16,7 ms, del orden de la diferencia media de retardo). Sin indicio de canal distinto del retardo; si aparece uno, se avisa antes de las definitivas.

Luz verde de Dirección a v7, v8 y v9 con la configuración aprobada.

## 2026-11-08 — Fase 2: ejecuciones piloto_v7, piloto_v8 y piloto_v9 (netem cada 15 s)

Las tres ejecuciones completadas con la configuración aprobada (netem cada 15 s, semillas 1003/1004/1005, atacante alternando W1/W2/W1). Ninguna salta la alarma de 30 s entre la hora anotada y la ventana real:
- piloto_v7: desfase inicio -4,8 s, desfase fin 24,0 s.
- piloto_v8: desfase inicio 5,1 s, desfase fin 5,7 s.
- piloto_v9: desfase inicio 3,4 s, desfase fin 0,2 s.

**Incidente en piloto_v9**: durante la preparación, dos procesos de netem_random.py corrieron brevemente a la vez (semillas 1004 y 1005), por un error de comando (python3 lanzado dos veces sin matar el primero). Se detectó antes de lanzar la captura: se mataron ambos procesos (pkill -9) y se relanzó uno solo con semilla 1005, confirmada en el log antes de capturar. La captura y la ventana de ataque de piloto_v9 no se vieron afectadas por el incidente.

## 2026-11-08 — Fase 2: control de contexto de v7–v9 (netem cada 15 s, leave-one-execution-out)

Método: contexto_8 con mín(N,3), J48 por defecto, leave-one-execution-out solo entre v7, v8 y v9, entrenamiento y test 1:1 (semilla 42), MCC no definido = 0.

MCC (TPR / TNR) por ejecución dejada fuera:
- N=1: v7, v8, v9 no definido (=0), el modelo predice siempre la clase legítima.
- N=2: v7 no definido (=0); v8 0,022 (0,991 / 0,013); v9 0,011 (0,991 / 0,011).
- N=3: v7 0,053 (0,600 / 0,453); v8 0,070 (0,504 / 0,566); v9 0,132 (0,539 / 0,593).
Medias (desviación típica): N=1 0,000 (0,000); N=2 0,011 (0,011); N=3 0,085 (0,042).

Regla del piloto (fijada el 07/11): media < 0,10 y ninguna > 0,30 con N=3. Resultado: media 0,085, máximo 0,132. Se cumple la regla. Observaciones: la media queda cerca del límite; v9 (0,132) supera el P95 de 0,09 de la simulación sin fuga con netem a 15 s, algo que por azar ocurre en ~14 % de los casos con 3 ejecuciones; los tres MCC de N=3 son positivos. Pendiente de la confirmación de Dirección.

## 2026-11-08 — Fase 2: piloto SUPERADO (decisión de Dirección)

Dirección da el piloto por superado según la regla fijada el 07/11: media 0,085 < 0,10 y ninguna ejecución > 0,30.
Matiz: los tres valores de N=3 son positivos (0,053; 0,070; 0,132), posible señal pequeña.
Revisión de duration − retardo de netem con N=3 en v7–v9 (mediana): ataque 1,04–1,05 ms; legítimo durante el ataque 0,94–0,99 ms; legítimo fuera del ataque 1,45–1,73 ms. No hay cola ni retraso en el atacante. No se identifica ningún canal sistemático.
Riesgo anotado: si el contexto real fuera ~0,08, con 8 ejecuciones el límite superior quedaría ~0,12 y N* saldría no definido para N >= 3.
El criterio NO se cambia.

## 2026-11-08 — Prerregistro de las 8 ejecuciones definitivas (LOIC)

Fijado por Dirección el 08/11, antes de la primera ejecución.
- Solo LOIC. Configuración final: netem cada 15 s, horas con segundos, ventana sacada de la captura, legit_mix.ps1, LOIC con la configuración por defecto.
- Identificadores: def_1 a def_8 (captura_def_N.pcap, netem_log_def_N.txt).
- Orden del atacante y semillas de netem:
  def_1 W1 2001 | def_2 W2 2002 | def_3 W2 2003 | def_4 W1 2004 | def_5 W1 2005 | def_6 W2 2006 | def_7 W2 2007 | def_8 W1 2008
  (el nodo que no ataca ejecuta legit_mix.ps1)
- Los pilotos v4–v9 no entran en el análisis final.
- Evaluación: dejando una ejecución fuera entre las 8; entrenamiento y prueba 1:1 con semilla fija; J48 por defecto (Random Forest como comprobación en N*); N = 1–15 y flujo completo.
- Comportamiento = orig_bytes, resp_bytes, orig_pkts, resp_pkts. Contexto = proto, service, conn_state y duration con N = mín(N,3).
- Criterio de MCC con IC95, t(7): límite inferior del comportamiento >= 0,90 y límite superior del contexto < 0,10. MCC no definido = 0.
- Tras cada ejecución: recuento de conexiones por clase y comprobación de la ventana.
- Propuesta del asistente, pendiente de confirmar por Dirección: una ejecución solo se repite por fallo técnico verificable (captura vacía, LOIC no arrancó, dos procesos netem), con la misma semilla y el mismo atacante. Nunca por el resultado del modelo.

## 2026-11-08 — Ejecuciones definitivas def_1 a def_8

Las 8 ejecuciones definitivas de LOIC se hicieron el 08/11 con la configuración prerregistrada (netem cada 15 s, semilla = 2000 + N, atacante según la tabla del prerregistro, legit_mix.ps1 en el otro nodo). Ficheros en prueba_fase1/: captura_def_N.pcap y netem_log_def_N.txt (no van a git). Zeek 9.0.0 (`/opt/zeek/bin/zeek -C -r`) sobre el pcap completo, logs en prueba_fase1/zeek_def_N/. Etiquetado con label_fase2 y resumen_fase2 (ventana real = primera y última conexión del atacante en la captura).

**Datos de campo** (horas apuntadas a mano con el reloj de las Windows = hora de Madrid, UTC+1; N legit_mix = contador del propio script):

| run | atacante | legítimo | semilla | inicio | LOIC start | LOIC stop | N legit_mix |
|---|---|---|---|---|---|---|---|
| def_1 | W1 (10.0.1.10) | W2 (10.0.2.10) | 2001 | 18:58 | 19:00 | no apuntada | 2361 |
| def_2 | W2 (10.0.2.10) | W1 (10.0.1.10) | 2002 | 19:27 | 19:29 | 19:37 | 2333 |
| def_3 | W2 | W1 | 2003 | 19:43 | 19:45 | 19:53 | 2365 |
| def_4 | W1 | W2 | 2004 | 19:58 | 20:00 | 20:08 | 2460 |
| def_5 | W1 | W2 | 2005 | 21:53 | 21:55 | 22:03 | 2445 |
| def_6 | W2 | W1 | 2006 | 22:39 | 22:41 | 22:49 | 2309 |
| def_7 | W2 | W1 | 2007 | 22:52 | 22:54 | 23:02 | 2505 |
| def_8 | W1 | W2 | 2008 | 23:06 | 23:08 | 23:16 | 2421 |

**Datos de la captura sacados en la GNS3 VM** (UTC; SYN puros desde la IP al puerto 80):

| run | primer paquete | SYN atacante (n; primero – último) | SYN legítimo |
|---|---|---|---|
| def_1 | 17:58:37.58 | 48575 (18:00:23.47 – 18:08:17.04) | 2235 |
| def_2 | 18:26:50.26 | 57807 (18:29:01.86 – 18:37:04.97) | 2301 |
| def_3 | 18:43:33.90 | 48441 (18:45:14.29 – 18:53:04.76) | 2331 |
| def_4 | 18:58:06.29 | 48126 (19:00:23.93 – 19:08:01.67) | 2440 |
| def_5 | 20:53:32.80 | 53914 (20:55:06.69 – 21:03:26.49) | 2418 |
| def_6 | 21:38:57.37 | 50252 (21:41:02.69 – 21:49:03.27) | 2294 |
| def_7 | 21:52:17.12 | 49759 (21:54:20.14 – 22:02:03.82) | 2481 |
| def_8 | 22:05:52.61 | 51943 (22:08:01.86 – 22:15:54.58) | 2386 |

**Conexiones por clase (Zeek, medidas sobre el pcap):**

| run | ataque | legitimo | sin_datos | otro |
|---|---|---|---|---|
| def_1 | 48575 | 2235 | 0 | 0 |
| def_2 | 57807 | 2301 | 0 | 1 |
| def_3 | 48437 | 2331 | 4 | 0 |
| def_4 | 48126 | 2440 | 0 | 0 |
| def_5 | 53914 | 2418 | 0 | 1 |
| def_6 | 50252 | 2294 | 8 | 0 |
| def_7 | 49759 | 2481 | 0 | 0 |
| def_8 | 51943 | 2386 | 0 | 0 |

**Ventana real (UTC, de las conexiones del atacante) frente a lo apuntado.** La comparación se hace en desplazamientos respecto al inicio de la captura, no en horas absolutas: el apuntado es (LOIC start − inicio) y (LOIC stop − inicio) en minutos; el real es (primera/última conexión del atacante − primer paquete). Desfase = real − apuntado; alarma si |desfase| > 30 s en inicio o fin. En def_1 solo se comprueba el inicio (no hay hora de parada).

| run | ventana real (UTC) | desplazamiento real (s) | desplazamiento apuntado (s) | desfase inicio / fin (s) | alarma |
|---|---|---|---|---|---|
| def_1 | 18:00:23.467 – 18:08:17.043 | 105,9 – 579,5 | 120 – no apuntada | −14,1 / n/a | no |
| def_2 | 18:29:01.858 – 18:37:04.971 | 131,6 – 614,7 | 120 – 600 | +11,6 / +14,7 | no |
| def_3 | 18:45:14.293 – 18:53:04.761 | 100,4 – 570,9 | 120 – 600 | −19,6 / −29,1 | no |
| def_4 | 19:00:23.933 – 19:08:01.670 | 137,6 – 595,4 | 120 – 600 | +17,6 / −4,6 | no |
| def_5 | 20:55:06.685 – 21:03:26.488 | 93,9 – 593,7 | 120 – 600 | −26,1 / −6,3 | no |
| def_6 | 21:41:02.692 – 21:49:03.274 | 125,3 – 605,9 | 120 – 600 | +5,3 / +5,9 | no |
| def_7 | 21:54:20.137 – 22:02:03.817 | 123,0 – 586,7 | 120 – 600 | +3,0 / −13,3 | no |
| def_8 | 22:08:01.860 – 22:15:54.576 | 129,3 – 602,0 | 120 – 600 | +9,3 / +2,0 | no |

Ninguna salta la alarma de 30 s. El desfase de fin de def_3 (−29,1 s) queda justo por debajo del umbral. En horas absolutas (apuntada − 1 h) el minuto de inicio y el de fin coinciden con la ventana real en las 8 ejecuciones (en def_1 solo el inicio).

**Contraste con la GNS3 VM.** La ventana real de Zeek coincide con el primer y último SYN de la VM al milisegundo en las 8 ejecuciones, y las filas `legitimo` coinciden exactamente con los SYN del legítimo. Las filas `ataque` + `sin_datos` coinciden con los SYN del atacante en 7 de 8; en def_6 las 50252 filas `ataque` coinciden con los SYN y las 8 `sin_datos` son FIN sueltos del servidor (estado SHR, 0 paquetes del cliente, sin SYN) de dos puertos reutilizados, por eso no cuentan como SYN puro. Las filas `otro` de def_2 y def_5 (1 cada una) son el router solicitation ICMPv6 (fe80::… → ff02::2) habitual de los pilotos. Las 4 `sin_datos` de def_3 son conexiones HTTP completas (SF) con orig_bytes vacío.

**Netem.** Cada netem_log tiene una sola semilla, la prerregistrada (2000 + N), y sorteos cada 15 s en eth0 y eth1: 50 sorteos por interfaz (def_1: 62; def_2: 52, porque netem se dejó corriendo tras terminar la captura). No hay procesos netem duplicados. La captura de def_1 duró 686 s (las demás ~712 s); su ventana de ataque está completa.

**SHA-256** (calculados desde los ficheros):

| run | pcap | netem_log |
|---|---|---|
| def_1 | 9735397cee6d60e3800f3bff0222cf015659e9f854a410ade4438bda143bc495 | 17c71b79b1a8a7d8fae6c532d825c42f4d6dc3ea2283795896de0b1c5f9660c8 |
| def_2 | 1577c8d87800948cdd406d092d5823c2cd9cec401eccc5db9e2718e8651c4092 | 3a8b89b8aeaac40c372844676b6108dc9e596cb4fbef828c43299350e585d45d |
| def_3 | 92459c9408651ac21d9479dbad1389a6aea3eda6ca517fadef6fabc40776e063 | ec6ec1c239f96db2c425754da6d486d3258ee4826a833573b4d0d95120406324 |
| def_4 | 6dd614020efa10fd83c0e6e28a38e919fa73991277e671475513e22a8935d9e1 | e8a35364610cdd015223e46432c1181d32f682a94611f0b19f4dffab870c5e3a |
| def_5 | 2a27e63555e436c1138faafbb336057826c5f7f6eb84374952b706815d850ee2 | f024a84ff3bd171bdb18cfdf49ea2b1336a16781c239422803ac276181e3f3d1 |
| def_6 | aab89ead21a387992dae783eb7089d29840a115944817f5e5b3a33a3ef25bb1a | 80c9ee6380058a816bf61c46d593796df12478259ef712a28fc35212b952a3df |
| def_7 | 46cc69e390105fb5b07b2e624f9a2c7dd834973e217306a30ecea1d1ab1ff51a | 2d1cd7b67f5b863fa43b6eac580d03d5660e67c5e750f1188188f83a742b8d39 |
| def_8 | 6282680a838780dc5eb90293594eac6186152bcc9ca16c62fed2fb5256a93484 | 954bb62234fc9beb91a1daf83c2aeb046d7b67f1aeb08cda2cedd776e4177948 |

Las 8 filas def_N de prueba_fase1/ejecuciones_fase2.csv se rellenaron con fecha, hora de inicio y fin de captura (primer y último paquete, UTC), ventana real (HH:MM:SS.mmm), hashes y netem_log; delay_w1_ms y delay_w2_ms = "variable_ver_log", igual que en v7–v9. atacante_so y legitimo_so se dejan vacías (no consta el dato de estas ejecuciones).

**Intentos descartados.** Todos por error de operación o fallo técnico, sin mirar ningún resultado del modelo; en todos se repitió con la misma semilla y el mismo atacante.
- def_1: tres intentos descartados. (a) Causa exacta desconocida. (b) legit_mix.ps1 de W2 con el contenido de netem_random.py. Comprobación por SHA-256 a posteriori: prueba_fase1/legit_mix.ps1 y lab/clients/legit_mix.ps1 son idénticos (1b9787f27f9399c38812c0f0ce5f239ebe8f68ab9254b1e08a99937d79a16a86); prueba_fase1/netem_random.py y lab/router/netem_random.py son idénticos (d267d6355d93f58fdb6bd2bc21e7c622e6da6d1c054b72cdaa4603b072a2d964); los dos ficheros son distintos entre sí, y legit_mix.ps1 nunca contuvo código de netem en el historial de git (una sola versión, 6542d4d). Además las fechas de modificación de ambas copias en prueba_fase1/ (07/11) son anteriores al intento (08/11). Por tanto la confusión no viene de ninguna de las copias de prueba_fase1/ ni del repo; el origen (p. ej. la copia en la carpeta compartida o en la VM) no se ha podido determinar. (c) Captura no generada porque se coló "date -u +%T" en la línea de tcpdump.
- def_2: un intento; las Windows se apagaron justo después de lanzar ini.sh 2. Causa no diagnosticada.
- def_3: un intento anulado al inicio por confusión de roles (se iba a usar W2 como legítimo en lugar de atacante, contra el prerregistro).
- def_5: un intento; las Windows se apagaron a mitad de ejecución. Causa no diagnosticada (no se recogió uptime/free/dmesg).

Los scripts prep.sh, ini.sh y fin.sh se crearon durante la jornada del 08/11 para reducir errores de escritura (semilla = 2000 + N y atacante según la tabla prerregistrada) y no son código de análisis. Están en lab/router/ (commit 67092b0).

## 2026-11-09 — Diseño del análisis definitivo (prerregistro)

Fijado antes de ejecutar ningún análisis sobre def_1 a def_8.
- Datos: las 8 ejecuciones def_1 a def_8. No entran v4–v9.
- Validación dejando una ejecución fuera (8 pliegues). Entrenamiento con las 7 restantes, prueba con la ejecución dejada fuera, ambos con muestreo 1:1 (todas las legítimas y una muestra aleatoria igual de ataque), semilla 42, como en v7–v9.
- J48 por defecto de Weka. Random Forest solo como comprobación en N*.
- N = 1 a 15 y flujo completo.
- Comportamiento = orig_bytes, resp_bytes, orig_pkts, resp_pkts. Contexto = proto, service, conn_state, duration con N = mín(N,3). Para N >= 3 y flujo completo el contexto es el de N = 3, y se calcula una sola vez.
- MCC no definido = 0.
- Resumen por N y por conjunto de características: MCC de cada pliegue, media y desviación típica, IC95 = media ± 2,365·sd/√8 (t(0,975; 7) = 2,365).
- Criterio de N*: el menor N con límite inferior del IC95 del comportamiento >= 0,90 y límite superior del IC95 del contexto < 0,10. Se informa además si el criterio se mantiene para todos los N mayores. N* no se elige a mano.

Añadidos de Dirección (09/11), también antes de ejecutar nada sobre def_1–8:
- Estabilidad: N* es el menor N tal que el criterio (límite inferior del IC95 del comportamiento >= 0,90 y límite superior del IC95 del contexto < 0,10) se cumple para ese N y para todos los mayores de la rejilla (hasta 15 y flujo completo "full").
- IC95 con t(7) = 2,365: media ± 2,365·sd/√8, sd muestral (n−1), sobre los 8 pliegues.
- RF como comprobación: Weka 3.8.6, RandomForest con parámetros por defecto y semilla 42 (-S 42), solo en el N* que salga, mismos 8 pliegues y mismo formato de CSV, para los dos conjuntos (16 filas).
- Sensibilidad con Bouckaert y Frank: definición exacta PENDIENTE de Dirección. No se implementa ni se calcula hasta que se añada la fórmula con un commit posterior.
- Regla general: no se cambia nada después de ver resultados.

Commit del prerregistro (diseño y añadidos): fa76b6f.

## 2026-11-09 — Prerregistro: método de muestreo, cálculo del MCC y sensibilidades (decisiones de Dirección)

Fijado antes de ejecutar nada sobre def_1–8. Sustituye a lo anterior sobre muestreo y rutas; el resto del prerregistro (diseño, estabilidad de N*, RF y rejilla) no cambia.

(a) **Método principal = el del piloto.** Entrenamiento: unión de las filas de las 7 ejecuciones de entrenamiento y muestreo 1:1 de esa unión (semilla 42). Prueba: muestreo 1:1 de la ejecución dejada fuera (semilla 42). Motivo: es el método validado por el piloto. Comprobación del código con v7–v9 (contexto, N = 3): 0,053 / 0,070 / 0,132, idéntico al control del piloto (código en fa209de).

(b) **MCC desde la matriz de confusión con precisión completa:** (TP·TN − FP·FN) / √((TP+FP)(TP+FN)(TN+FP)(TN+FN)), valiendo 0 si algún margen es 0 (MCC no definido = 0). TPR y TNR también con precisión completa. Las comparaciones con 0,90 y con 0,10 se hacen con precisión completa. El MCC de Weka (3 decimales) solo se usa como comprobación: si difiere más de 0,001 del de la matriz en cualquier celda, se para. Cuantil t exacto: t(0,975; 7) = 2,364624 en todos los cálculos (el 2,365 del diseño es su redondeo).

(c) **Observación declarada antes de ejecutar.** Con muestreo por ejecución (1:1 en cada ejecución de entrenamiento y luego unión), el control de contexto de v7–v9 con N = 3 daba 0,041 / 0,146 / 0,114 (media 0,100), es decir, justo en el umbral de la regla del piloto (< 0,10), frente a 0,053 / 0,070 / 0,132 (media 0,085) con el método principal.

(d) **Sensibilidad de muestreo (prerregistrada).** El mismo análisis sobre def_1–8 con muestreo por ejecución (1:1 en cada ejecución de entrenamiento, luego unión; prueba igual que en el principal; semilla 42). Solo se informa; no cambia N*.

(e) **Tres N* en el informe final**, todos con la regla de estabilidad (menor N de la rejilla 1..15, full tal que, para ese N y todos los siguientes, incluido full, límite inferior del IC95 del comportamiento >= 0,90 y límite superior del IC95 del contexto < 0,10):
- (a) principal: muestreo de la unión + IC t(7) simple, media ± 2,364624·sd/√8.
- (b) muestreo de la unión + IC con la corrección de Nadeau y Bengio / Bouckaert y Frank: media ± 2,364624·sd·√(1/8 + n2/n1), con n2/n1 = instancias de prueba / instancias de entrenamiento de cada pliegue tras el muestreo (se usa la media de los 8 pliegues y se informa de su valor), gl = 7, r = 1.
- (c) muestreo por ejecución + IC t(7) simple.
Se indica si los tres coinciden. El principal es (a); (b) y (c) no lo sustituyen.

(f) **Random Forest** (Weka 3.8.6, parámetros por defecto, -S 42) solo en el N* de (a), para los dos conjuntos, método de la unión, mismos 8 pliegues y mismo formato; si el N* de (a) no está definido, no se ejecuta. No se ejecuta en los N* de (b) ni (c).

Salidas en results/def_loo/ (conn.log truncados y resultados por conjunto y N en caché para poder reanudar). Normas: no se interpreta ni se ajusta nada tras ver resultados; si un pliegue falla o Weka y la matriz difieren en más de 0,001, se para.

Commit del prerregistro del muestreo: 2b2017b.

## 2026-11-09 — Resultados del análisis definitivo LOIC (J48 leave-one-execution-out): congelación

Resultados del paso B del prerregistro sobre def_1–8 (método principal: unión; sensibilidad: por ejecución; RF solo en el N* de (a)). Aquí se congelan antes de cualquier lectura posterior.

**N* (los tres coinciden: N* = 4)**, con la regla de estabilidad (hasta "full"):
- (a) principal, unión + IC t(7): N* = 4. En N = 3 falla el comportamiento (límite inferior del IC95 = 0,1668 < 0,90); de N = 4 en adelante (hasta full) el límite inferior es 1,0000. El contexto cumple (< 0,10) en todos los N: límite superior 0,0228 desde N = 3.
- (b) unión + IC con corrección de Nadeau y Bengio / Bouckaert y Frank (n2/n1 medio = 0,142883): N* = 4. En N = 3 falla el comportamiento (límite inferior 0,1625); desde N = 4, 1,0000. Contexto: límite superior 0,0572 desde N = 3.
- (c) por ejecución + IC t(7): N* = 4. En N = 3 falla el comportamiento (límite inferior 0,1668); desde N = 4, 1,0000. Contexto: límite superior 0,0604 desde N = 3.

**SHA-256** de los resultados (results/def_loo/, ficheros del árbol de trabajo con saltos de línea LF):

| fichero | SHA-256 |
|---|---|
| def_loo_j48.csv (256 filas) | 17cb50830fd89dbf6f683a9f598b07e1daf4c03836d13a0da92bf3f44cb5658b |
| def_loo_j48_por_ejecucion.csv (256 filas) | 22c917f123d45cd9e4dc8462cf9a63c8c55deda503a3df3e27579dc518af0a68 |
| def_loo_tamanos.csv | eb986f44b174af7494136e983ab396c3e625a6a5b8fc2d12947dca1e5bf9ed31 |
| def_ic95.csv | cff98c93a7552ce996d7eb885d66dbf42299393d8bce31462617c4068c8a379f |
| def_nstar.csv | 14066e11acad15161d812cbbc1e0c98007b9c45816bf9238961708a512a4e21c |
| def_loo_rf_nstar.csv | 6e5959385e1540801543397a9f9ca411d950c19c9a2549ae381327bbb033acee |

**Commits:** c9638fc (muestreo_1a1 y arff_fase2), fa209de (código del análisis), 2b2017b (prerregistro del muestreo), 1d225bf (hash del prerregistro), 10c091f (resultados).

**Anomalías declaradas:**
1. Comportamiento MCC = 1 exacto con sd = 0 de N = 4 a full, con J48 y RF.
2. Contexto N = 3 (unión): def_2 y def_8 dan −0,19; el resto, entre −0,015 y 0,048.
3. Fallo de formato np.float64 en def_ic95.csv: pliegues sin cambios, relanzado desde caché, commit 66b2b0c.

## Pendiente (actualizado 2026-10-20)

El barrido DDoS (N = 1..15 y flujo completo) necesita, en este orden:

1. **Propagación de etiquetas y ARFF por N.** Para cada N:
   - Unir los conn.log de los `occ{k}` y emparejar cada conexión con la de referencia en dos pasos: 5-tupla + `ts` exacto; después, 5-tupla con |diferencia de `ts`| ≤ 10 µs y candidato único.
   - Exigir emparejamiento 1:1: ninguna conexión de referencia (no EXCLUIDO) ausente, ninguna sobrante ni repetida.
   - Escribir el ARFF en el **orden del conn.log de referencia**, con un CSV paralelo que guarde la clave de cada fila (uid de referencia, 5-tupla, `ts`). Así todos los ARFF (cada N y el completo) tienen las mismas conexiones en el mismo orden, y las particiones de la validación cruzada son idénticas entre N.
   - Decidir qué se hace con ICMP y el resto de tráfico que no es TCP/UDP, que el truncador no corta: excluirlo del ARFF o documentar que conserva el flujo completo.
2. **Script de barrido con semillas.** Para cada N (y el flujo completo), J48, RandomForest y PART con las opciones por defecto de Weka 3.8.6, `-x 10` y `-s 1..10`. Se extrae el F1 por clase de cada ejecución (validada por contenido) y se calculan su media y su desviación típica. Se registra también la semilla propia de RandomForest (`-S`, por defecto 1).
3. **Cálculo del N mínimo.** Menor N tal que, para ese N y todos los mayores, el F1 medio se mantiene en al menos el 90 / 95 / 99 % del F1 con flujo completo.
4. **Resúmenes descriptivos:**
   - por N y clase, la `duration` de las conexiones truncadas (tiempo hasta el paquete N): mediana, p90 y máximo;
   - por clase, la distribución de `orig_pkts + resp_pkts` en el conn.log completo.
5. **Comprobaciones adicionales del truncador:**
   - byte a byte por conexión: los paquetes de cada conexión en el pcap truncado son exactamente sus N primeros, en el mismo orden;
   - comprobación independiente de Zeek con tshark. La versión instalada (3.6.2) **no tiene** `tcp.stream.pnum`: se cuenta por `tcp.stream`/`udp.stream` con `uniq -c` en cada `occ{k}`, donde cada 5-tupla tiene una sola conexión.
6. **Etiquetado del martes (SSH-Patator):**
   - parametrizar `label_conn.py` por escenario (IPs, puerto, ventana, etiqueta, exclusiones), tomando IPs y horarios de la documentación oficial del CIC y de [13];
   - añadir la regla de intentos sin efecto ("Attempted", Liu et al. 2022), que generaliza `sin_datos`;
   - recalcular `DOMINIO_SERVICE` y el dominio de clase;
   - calcular en la validación el umbral de fragmentación fijado (más del 0,1 % de conexiones, o cualquier conexión de ataque).
7. **Ampliación de características por conexión.** `ampli_conn.zeek` (apartado del 29/09) y zeek-flowmeter (apartado del 05/10) se refieren al **mismo pendiente**: decidir si se enriquece el conn.log estándar con características adicionales. Son dos posibles implementaciones (un script de Zeek propio o el paquete zeek-flowmeter). Ninguna está decidida ni implementada. Mientras no se decida, la referencia J48 no es definitiva.

## 2026-11-07 — Fase 2: piloto 1 descartado, rediseño del tráfico legítimo (decisiones de Dirección)

**Piloto 1 (captura_piloto01_v3.pcap) descartado.** Causa: el generador de tráfico legítimo (legit_loop.ps1, Invoke-WebRequest en bucle) reutilizaba la misma conexión TCP por keep-alive HTTP. Zeek identifica flujos por conexión TCP, así que ~100 peticiones legítimas en 12 minutos se registraron como 1 solo flujo, frente a 88.636 flujos del ataque (LOIC abre una conexión nueva por petición). Con 1 solo flujo legítimo no se puede evaluar el gate check de contexto ni ningún entrenamiento posterior.

**Decisiones de Dirección (07/11/2026) para el rediseño:**

1. Tráfico legítimo generado SIEMPRE desde el Windows que hace de legítimo en esa ejecución, nunca desde el router Linux (evita una fuga por huella de sistema operativo). Mezcla de tres patrones, todos con curl.exe:
   - Peticiones sueltas: `curl.exe <url>` a rutas variadas, una conexión por petición.
   - "Visitas": `curl.exe url1 url2 url3 ...` en una sola invocación, una conexión con varias peticiones (como un navegador real).
   - Ráfagas: varias invocaciones de curl.exe lanzadas a la vez durante unos segundos (Start-Process o Start-Job).
   No se fuerza el cierre de conexión en todo el tráfico; la mezcla de patrones es intencionada.

2. Volumen objetivo: mínimo 1.000 conexiones legítimas por ejecución, apuntando a varios miles.

3. Proporción de análisis (prerregistrada): por ejecución, se usan todas las conexiones legítimas más una muestra aleatoria del mismo tamaño de conexiones de ataque (1:1, con semilla fija anotada).

4. Retardos de red: el router re-sortea el retardo de cada cliente cada minuto (uniforme 10–100 ms, sin jitter), con la semilla anotada. Evita que un retardo fijo por cliente se confunda con una fuga de identidad de clase.

5. Control del piloto (3 ejecuciones de prueba): MCC del modelo de solo contexto < 0,10 en CADA una de las 3 ejecuciones. El criterio con IC95 se reserva para las 8 ejecuciones definitivas.

6. Cambio de topología: de 4 clientes (2 Windows + 2 Linux) a 2 Windows clonados de la misma imagen (W1 y W2), alternando el papel de atacante/legítimo entre ejecuciones. Justificación: ambos papeles comparten la misma huella de máquina, así que el modelo no puede aprender a distinguir ataque de legítimo por características del sistema operativo o del hardware virtual.

7. Tras cada ejecución, contar las conexiones por clase (legítima/ataque) antes de pasar a la evaluación, como comprobación del volumen mínimo del punto 2.

**Próximo paso:** reescribir el generador de tráfico legítimo con los tres patrones de curl.exe, y el script de netem con re-sorteo cada minuto. Repetir el piloto 1 (4º intento) con estos cambios.

## 2026-11-07 — Fase 2: regla de etiquetado por papel de nodo (decisión de Dirección)

El margen de 1.800 s usado en Fase 1 (CICIDS2017) no es aplicable a Fase 2: en una ejecución de 12 minutos se comería toda la ejecución. Dirección (07/11/2026) fija en su lugar una regla por papel de nodo, no por margen temporal:

- **Nodo atacante** (ejecuta LOIC) dentro de [inicio real, fin real] del ataque → clase `ataque` (salvo `sin_datos`, conexiones sin bytes transferidos).
- **Nodo atacante** fuera de esa ventana, a cualquier distancia → `EXCLUIDO contiguo`. Nunca se etiqueta como benigno: en el escenario GNS3 el nodo atacante solo ejecuta LOIC, así que cualquier conexión suya fuera de ventana es residual del ataque, no tráfico legítimo.
- **Cliente legítimo** → siempre clase `legítimo`, incluida la cola tras el fin del ataque.

Los 10 s propuestos como margen de exclusión temporal NO se aprueban como frontera; quedan como **umbral de alarma**: si una conexión del nodo atacante aparece a más de 10 s fuera de la ventana real, hay que revisar esa ejecución antes de usarla (posible fallo del montaje, no simple cola de LOIC).

Por cada ejecución hay que informar el número de conexiones `contiguo` (nodo atacante fuera de ventana) y la duración de la cola (tiempo entre el fin real del ataque y la última conexión del atacante).

**piloto_v4 (primera comprobación de la regla):** 491 conexiones `contiguo` (10.0.2.10 fuera de la ventana 11:24:00–11:32:00 UTC), cola de 4,84 s tras el stop (último paquete a las 11:32:04,84 UTC). Por debajo del umbral de alarma de 10 s: no requiere revisión adicional.

## 2026-11-07 — Fase 2: confirmación de netem por minuto y comportamiento de LOIC (decisiones de Dirección)

**Netem por minuto confirmado (sustituye a la fase 0).** El router re-sortea el retardo de eth0 y eth1 cada 60 s (uniforme 10-100 ms, sin jitter, semilla anotada por ejecución). eth0 y eth1 son las interfaces hacia los clientes W1 y W2 respectivamente (no hacia el servidor): confirmado por la topología ya documentada (eth0/eth1 llevaban el netem manual original de 58/100 ms en los pilotos anteriores; eth2-eth3 sin uso; eth4 es la interfaz hacia el servidor 10.0.100.0/24, donde se captura siempre). Esta decisión sustituye al retardo fijo por cliente y ejecución de la fase 0.

**Comportamiento de LOIC (NewEraCracker) en este montaje:** con método HTTP, LOIC envía `HEAD /` (no GET) con User-Agent aleatorio, y la respuesta del servidor es de 238 B sin cuerpo, con cierre por RST. Esto es distinto del GET de ~20 bytes documentado para CICIDS2017. Es relevante porque explica por qué `duration` del flujo completo separa casi perfectamente ataque/legítimo en el piloto_v4 (MCC=0,799): no es una fuga de contexto, es que LOIC y curl.exe generan un patrón de duración de flujo distinto por diseño (ver entrada siguiente).

## 2026-11-13 — Ataque 2: imagen Docker del cliente Linux (wrk + Chromium headless)

Imagen `lab-cliente-ataque2:1` (`lab/cliente_ataque2/Dockerfile`), pensada para red aislada: todo el software va horneado en la imagen y nada se descarga en runtime.

- **Base fijada por digest:** `debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc`.
- **wrk:** paquete de apt de bookworm, `4.1.0-3+b2` (no hizo falta compilarlo).
- **Playwright:** `1.65.1` (última publicada en PyPI a 13/11/2026), con Chromium 158.0.8127.18, en un venv `/opt/pw` y navegadores en `/opt/pw-browsers`.
- **Desviación respecto al Dockerfile propuesto:** se añade `libatomic1` a los paquetes apt. El `node` empaquetado en Playwright lo necesita antes de que `playwright install --with-deps` pueda instalar nada (la primera build falló con exit 127).
- **tcpdump** 4.99.3 incluido solo para las pruebas de medición; quitable en la imagen definitiva.
- **Tamaño:** 2,02 GB.
- **Comprobación sin red:** `docker run --network none` → `playwright install chromium` termina con código 0 sin descargar nada y Chromium arranca y renderiza una página.

## 2026-11-14 — Figuras y tablas de LOIC para la memoria (desde resultados congelados)

Generadas por `src/validation/figuras_loo.py` (`python -m src.validation.figuras_loo`) a partir de `results/def_loo/*.csv`, **sin relanzar ningún análisis ni modelo**. Antes de dibujar se comprobó que los seis SHA-256 de `results/def_loo/` coinciden con los de la congelación del 09/11 (commit 96a967c). El script repite además estas comprobaciones de cifras y se detiene si fallan: N\* = 4 en las tres variantes; límite superior del IC95 del contexto en N\* = 0,023 / 0,057 / 0,060; comportamiento N = 3: 0,176 [0,167; 0,185]; contexto N ≥ 3 (hasta «completo»): −0,052 [−0,126; 0,023]. Todas se cumplen.

**Fuentes:** `def_ic95.csv` (método principal: unión + IC t(7)), `def_nstar.csv`, `def_loo_j48.csv`, `def_loo_rf_nstar.csv`, `def_loo_tamanos.csv`; atacante y semilla de cada ejecución de `exploratorio/contexto_n3_por_pliegue.csv`. `results/def_loo/cache` no se toca.

**Figura b (`fig_orig_bytes_n4_EXPLORATORIA`) es EXPLORATORIA**, igual que `results/def_loo/exploratorio/`: no forma parte del prerregistro. Usa los conn.log truncados a N = 4 que ya estaban en `data/zeek/`, sin muestrear, con las 8 ejecuciones juntas (408.813 conexiones de ataque, 18.886 legítimas: los mismos totales que `exploratorio_resultados.txt`). Sus datos son `fig_orig_bytes_n4_EXPLORATORIO_datos.csv`. Las 3 conexiones de ataque con `orig_bytes` = 0 quedan fuera del eje y se indican en la figura.

**Formato:** tablas con coma decimal y 3 decimales; los CSV usan `;` como separador porque la coma es el decimal. Las figuras no llevan fecha ni versión en los metadatos: dos ejecuciones dan los mismos bytes.

**SHA-256** (en `results/def_loo/`, saltos de línea LF):

| fichero | SHA-256 |
|---|---|
| figuras/fig_mcc_por_n.pdf | 6ac341cd6682fef8c082134df63b75bbe646d455b4238f2d49426a7c02968723 |
| figuras/fig_mcc_por_n.png | 6a064cd287165664a8a8908316db418acfd413259db09da4ff63190da540d7ab |
| figuras/fig_orig_bytes_n4_EXPLORATORIA.pdf | a55c53a5d22a67fa6520a4ab8c8f53de4b13b464524f5a7d0871ef1e4ca1accc |
| figuras/fig_orig_bytes_n4_EXPLORATORIA.png | c207f312fdf97cc517d2921441f5792cf3432194df0f173b9fdb6516e0dff214 |
| figuras/fig_orig_bytes_n4_EXPLORATORIO_datos.csv | 69682e17c69954452fbdeab5fe03e59391cb270f5265bc529cd3136d5b85cf0b |
| tablas/tabla_mcc_por_n.csv | be531e3adac05fe32af5d6b254e17f3ea73d5f872e0d5c67437d69bd35d8532b |
| tablas/tabla_mcc_por_n.md | 95f83c7b4f8e172f52153095571730fc6871bab649733f8e3a4355d57d6a075e |
| tablas/tabla_nstar_variantes.csv | 9cc4abc600562b1536f1980dd128c0a5882899d13d7a0087c3c247d547fe8e44 |
| tablas/tabla_nstar_variantes.md | 5567a89f254a777790c6627fa241aab3311b46422ae5955c1b26f524594da4a2 |
| tablas/tabla_pliegues.csv | b3a96769ff3ce593466b84a35cdcf6989c0b1d9bd308b27b7beb31f19ffa89ea |
| tablas/tabla_pliegues.md | 08283364b3a1a1c70ae75673423c6986a0a59aa2327d21cf23af9f6604552c2e |
| tablas/tabla_rf.csv | b3d8507a98ce75733ff50c22254df126d804915199cb43f06ffc973986f8a686 |
| tablas/tabla_rf.md | f13a88d69de728d6a4fc70653f3bcc5e9af0796894f1f11e8db97af7c9fb1d9d |
| tablas/tabla_tamanos.csv | 30f22f5077ee8ffb8091be195ab312a3f752b5571c465539fa31c0be429a04d3 |
| tablas/tabla_tamanos.md | 79f90ae3e1726589756d245dfb252804b69d33be37660eae995d908c0f17ad84 |

## 2026-11-19 — Retoques de las figuras y tablas del 14/11, e imagen de dos paneles (CICIDS2017 y escenario)

Solo presentación; los datos no cambian (los seis SHA-256 de `results/def_loo/*.csv` siguen siendo los de la congelación del 09/11).

- **Signo menos tipográfico (−, U+2212)** en las tablas y en el eje Y de las figuras, en lugar del guion.
- **Eje Y de `fig_mcc_por_n`:** etiqueta corta («MCC medio»; el tipo de IC pasa al título de cada panel o al pie de figura), rango de −0,2 a 1,05 con marcas cada 0,2.
- **`requirements.txt`:** añadidos `matplotlib==3.11.2` y sus dependencias (`contourpy`, `cycler`, `fonttools`, `kiwisolver`, `packaging`, `pillow`, `pyparsing`). El fichero sigue en UTF-16 con BOM y CRLF.
- **Figura nueva `fig_mcc_por_n_dos_paneles`** (para 6.1–6.2): MCC de comportamiento y de contexto frente a N, con los umbrales 0,90 y 0,10 y el mismo estilo y eje Y en los dos paneles. Panel izquierdo: CICIDS2017 (`results/apartado1/c_modelos_por_n.csv`, J48, validación cruzada 10×10, contexto de 8 atributos, IC95 corregido). Panel derecho: escenario (`def_ic95.csv`, método principal, IC t(7)), con N\* = 4. En CICIDS2017 no hay N\* definido, así que no se marca.

Ficheros que cambian (los demás de la entrada del 14/11 no cambian de hash):

| fichero | SHA-256 |
|---|---|
| figuras/fig_mcc_por_n.png | c56cb8f7699b74dbb22f4cde9a918e01af4ed6f5053f91048308d2d953ad4527 |
| figuras/fig_mcc_por_n.pdf | d4699b0e18c31f5bd5890cf4af27117e7290d7b49bc94c83a8097ea086920dc1 |
| figuras/fig_mcc_por_n_dos_paneles.png | ee38b7ff1733e37f39462137a4aab1ffe9f6d421aca166d5f8edebef7ca97560 |
| figuras/fig_mcc_por_n_dos_paneles.pdf | c26a6296567ea8bec533fb267499fde0fd6c2a9b009905496e602ec5b75852f2 |
| tablas/tabla_mcc_por_n.csv | 89c37413d4f1eaf66309366090ca556a621e39f170264bc60b76b0682abea6f5 |
| tablas/tabla_mcc_por_n.md | 5f466ec9e79043baf1f2b9559bba38b93ccb931acc176c40fa74237a9e5b5a34 |
| tablas/tabla_pliegues.csv | 2fd06353c15df7da5d854855cce256aea7b32702dc8211ca353e81bdb2ef5914 |
| tablas/tabla_pliegues.md | 41c3e986ea42e508d81dc6cc8977a4dec2f2428b9de7c50829407aa1793d6173 |
| tablas/tabla_rf.csv | a7a37f38e89ce0ced2a79b9ab0f54198583b63ef43117bc198984868c4b202c1 |
| tablas/tabla_rf.md | 238e38823e6df76312b7dcc73877ea38be7f2377598c97370a73f7c4e6283931 |

## 2026-11-19 — PRERREGISTRO de los análisis posteriores pedidos por el tutor (puntos 1, 2 y 3)

Decisión de Dirección (19/11/2026). **Todos son análisis POSTERIORES a los resultados de LOIC**: se conocen ya los resultados congelados (09/11, commit 96a967c), la lectura exploratoria del J48 (20bd794) y las figuras del 14/11 (0ee57e2). Se declaran como tales y no sustituyen a los resultados del 09/11, que no se tocan. Las salidas van a directorios nuevos (`results/def_loo_p1/`, etc.); `results/def_loo/` y su caché no se modifican.

### Punto 1 — Tamaño de los paquetes y conjuntos de comportamiento separados (se ejecuta el 19/11)

**(i) Tabla del tamaño de los paquetes 1 a 6 de cada conexión, por clase.**
- Datos: def_1–def_8, TCP. Los paquetes son los de los pcaps truncados a N = 6 que ya existen (`data/truncados/def_k_n6_occ*.pcap`, producidos por el truncador validado). Cada fichero `occ` tiene una sola conexión por 5-tupla, de modo que `tcp.stream` identifica la conexión.
- Herramienta: tshark 3.6.2 (WSL), campos `frame.time_epoch`, `ip.src`, `ip.dst`, `ip.len`, `tcp.srcport`, `tcp.dstport`, `tcp.len`, `tcp.stream`. No se lee la carga útil.
- Paquete k (k = 1..6) = k-ésimo paquete de la conexión en el orden del pcap, contando los dos sentidos. Sentido: origen→respuesta o respuesta→origen según el `id.orig_h` de la conexión de Zeek.
- Clase: la de `label_fase2` sobre el conn.log completo (ataque / legítimo; `sin_datos` y `otro` no se tabulan). La conexión del pcap truncado se empareja con el conn.log truncado por 5-tupla y ts más cercano (tolerancia 1 ms), el mismo emparejamiento que ya usa el análisis. Si algún flujo no empareja de forma única, se informa y se para.
- Por clase, sentido y k: número de paquetes, y mínimo, mediana y máximo de la longitud IP y de la carga TCP (`tcp.len`), más el número de valores distintos. Se informa también del número de conexiones UDP/ICMP, que quedan fuera de la tabla.

**(ii) Análisis LOO idéntico al del 09/11** (paso B del prerregistro de esa fecha): unión 1:1 con semilla 42, J48 por defecto, N = 1..15 y «completo», 8 pliegues leave-one-execution-out sobre def_1–def_8, MCC desde la matriz de confusión (control con el MCC de Weka, tolerancia 0,001), mismo criterio de N\* (menor N tal que, para él y todos los siguientes, incluido «completo», el límite inferior del IC95 del comportamiento ≥ 0,90 y el límite superior del IC95 del contexto < 0,10). Se mantienen las tres variantes (a) unión + IC t(7) (principal), (b) unión + IC con la corrección de Nadeau y Bengio, (c) muestreo por ejecución + IC t(7).
- **Dos conjuntos de comportamiento nuevos:** `comportamiento_orig_bytes` = {orig_bytes} y `comportamiento_resto` = {resp_bytes, orig_pkts, resp_pkts}. Cada uno sustituye al comportamiento de cuatro atributos en la condición del comportamiento.
- **El contexto no cambia:** se reutilizan las filas de contexto de `results/def_loo/def_ic95.csv` (congeladas, SHA-256 verificado antes de usarlas). No se vuelve a calcular.
- **Árbol por pliegue:** para cada conjunto, J48 reentrenado con los mismos ARFF en el N\* de la variante (a); si no está definido, en N = 4 (el N\* del 09/11). Se informa de atributo y umbral de la raíz, número de hojas y matriz de cada pliegue, y se comprueba que la matriz reentrenada coincide con la del LOO.
- No se ejecuta Random Forest.

### Punto 2 — Laboratorio del viernes (20/11)

Dos escenarios nuevos, **sin piloto (declarado)**, 4 ejecuciones cada uno, 12 min con reparto 2/8/2 (legítimo / ataque / legítimo), nodo atacante W1, W2, W2, W1:
- **2a:** LOIC frente a Edge sin interfaz. Semillas de netem 4001–4004.
- **2b:** inundación con curl frente a `legit_mix.ps1`. Semillas de netem 5001–5004.

Evaluación (en las dos familias, solo comportamiento, N = 4):
- **(i) «Modelo ya entrenado».** J48 entrenado con las 8 definitivas (unión 1:1, semilla 42), N = 4, conjunto de comportamiento de cuatro atributos. Se aplica a **todos** los flujos nuevos, sin muestrear. Resultado: porcentaje de flujos predichos como ataque por clase y por ejecución.
- **(ii) LOO con 4 pliegues** sobre las ejecuciones de cada escenario, mismo método y criterio. IC95 con t(3) = 3,182.

### Punto 3 — Detección por tasa de SYN (sobre def_1–def_8 y las 4 de 2b)

- Serie: SYN cliente→servidor (bandera SYN sin ACK) por ventanas de 100 ms y, como sensibilidad, de 1 s.
- **Umbral** = máximo del recuento por ventana en las ventanas **sin ataque** de las **otras** ejecuciones (dejar una fuera).
- Por ejecución: (a) tiempo hasta la detección desde el primer SYN del atacante; (b) número de falsas alarmas en los periodos solo legítimos.
- Precisiones operativas que fijo aquí, antes de ejecutar: detección = primera ventana con recuento **estrictamente mayor** que el umbral, con la alarma al cierre de la ventana; ventanas alineadas a múltiplos de su duración en tiempo de captura; periodo de ataque = `ventana_real` de `label_fase2` (ts mínimo a ts máximo de las conexiones del atacante); periodos solo legítimos = ventanas enteras fuera de ese intervalo; falsa alarma = ventana de ese periodo con recuento > umbral.

### Qué NO es este prerregistro
No cambia ninguna decisión del 07/11 ni del 09/11, no reabre N\* = 4 y no ajusta nada tras ver resultados. Si un paso falla o una cifra de control no cuadra, se para y se informa.

## 2026-11-19 — Resultados del punto 1 del prerregistro (ANÁLISIS POSTERIOR): tamaño de los paquetes y conjuntos de comportamiento separados

Ejecutado según el prerregistro del commit 6c499ed, hecho antes de ejecutar nada. Código: `src/validation/tabla_paquetes_p1.py` (i), `src/validation/analisis_p1.py` (ii) y `src/ml/arff_fase2.py` (conjuntos de comportamiento generalizados). Salidas en `results/def_loo_p1/`. `results/def_loo/`, su caché y los ARFF del 09/11 no se han tocado (los seis SHA-256 de `results/def_loo/*.csv` siguen siendo los del 09/11). Es un análisis POSTERIOR a los resultados de LOIC y no sustituye a los del 09/11.

### Incidencias durante la ejecución (declaradas)
1. **Primera pasada de (i) abortada por la regla de parar.** En def_3, 7 de 50.772 flujos no emparejaban con el conn.log truncado. Causa (no es un problema de los datos): el pcap tiene timestamps no monotónicos y en esos 7 flujos los paquetes 3 a 6 llevan un ts 72 ms anterior al del SYN. Yo emparejaba por el ts mínimo del flujo; Zeek fija el ts de la conexión con el primer paquete **en orden de fichero**. Corregido: se empareja por el ts del primer paquete en orden de fichero (precisión del «ts más cercano, tolerancia 1 ms» del prerregistro). Los flujos con ese desorden se cuentan en `tabla_tamano_paquetes_1a6_control.csv`: 7, todos en def_3.
2. **Primer lanzamiento de (ii) abortado por el control previo.** El control compara con `def_loo_j48.csv` leído con pandas, que redondea el último decimal del MCC (…4022 frente a …40219). No era una diferencia de datos; se corrigió leyendo el texto exacto y se relanzó.
3. **Control del código generalizado:** el comportamiento de cuatro atributos en N = 3 y 4 reproduce byte a byte los ARFF del 09/11 y la matriz y el MCC de `def_loo_j48.csv` (`CONTROL OK` en el log).

### (i) Tamaño de los paquetes 1 a 6 (TCP, def_1–def_8)
Fichero: `tabla_tamano_paquetes_1a6.csv/.md` (y la versión por ejecución). Control: 408.813 flujos de ataque y 18.886 legítimos, los mismos totales que el etiquetado; 12 conexiones `sin_datos` y 2 `otro` (ICMPv6, una en def_2 y otra en def_5) fuera de la tabla. Resumen (longitud IP / carga TCP, en bytes):
- Paquetes 1 y 2 (SYN y SYN-ACK): 52 / 0 en las dos clases.
- **Petición de ataque** (origen→respuesta): carga de 130, 131, 137 o 138 B (mediana 131); en 9.141 de 408.813 flujos (el 2,2 %) el paquete 4 ya es del servidor porque la petición viaja en el paquete 3 (ip.len hasta 178).
- **Petición legítima:** carga de 75, 81, 84, 85, 88, 89 o 90 B (mediana 85); longitud IP hasta 130. En 27 de 18.886 flujos el paquete 4 ya es del servidor.
- **Respuesta:** el ataque recibe siempre 238 B de carga (HEAD, sin cuerpo); el legítimo, de 37 a 491 B (11 valores distintos en el paquete 6).
- Las dos clases quedan separadas en tamaño de petición (130–138 B frente a 75–90 B) y en tamaño de respuesta (238 B exactos frente a 37–491 B).

### (ii) LOO con comportamiento separado (J48, unión 1:1, semilla 42, N = 1–15 y «completo»)
N\* (menor N con límite inferior del IC95 del comportamiento ≥ 0,90 y límite superior del contexto < 0,10 para él y todos los siguientes). Coinciden las tres variantes (a), (b), (c):

| conjunto | N\* | límite superior del contexto (a / b / c) |
|---|---|---|
| {orig_bytes} | **4** | 0,023 / 0,057 / 0,060 |
| {resp_bytes, orig_pkts, resp_pkts} | **7** | 0,023 / 0,057 / 0,060 |

MCC medio [IC95], variante (a): {orig_bytes} 0,176 [0,167; 0,185] en N = 3 y 1,000 [1,000; 1,000] desde N = 4 (0,999 [0,999; 1,000] en N = 8); {resto} 0,000 hasta N = 3, 0,093 [0,083; 0,103] en N = 4, 0,495 en N = 5, 0,584 en N = 6 y 1,000 desde N = 7 (tabla completa en `p1_tabla_mcc_por_n`). {orig_bytes} reproduce el comportamiento de cuatro atributos del 09/11 (N\* = 4) salvo en N = 8; {resto} necesita tres paquetes más.

**Árbol por pliegue** (J48 reentrenado con los mismos ARFF en el N\* de (a); la matriz coincide con la del LOO en los 16 casos):
- {orig_bytes}, N = 4: en los 8 pliegues, una sola división `orig_bytes <= 90` → BENIGN, `> 90` → DDoS, 2 hojas.
- {resto}, N = 7: en los 8 pliegues, una sola división `resp_bytes <= 238` → DDoS, `> 238` → BENIGN, 2 hojas. `orig_pkts` y `resp_pkts` no entran en el árbol.

Lectura, que es descriptiva y no un resultado nuevo: con las cabeceras HTTP actuales, el tamaño de la petición (131–138 B frente a 75–90 B) o el de la respuesta (238 B de un `HEAD` sin cuerpo frente a una respuesta `GET` con cuerpo) bastan por sí solos para separar las clases.

### Recuentos para la memoria (punto 4)
Fuente: `prueba_fase1/ejecuciones_fase2.csv` (16 filas), la bitácora y los `conn.log` de Zeek; detalle en `recuentos_ejecuciones.csv`.

| concepto | recuento |
|---|---|
| Ejecuciones con captura registrada | 16 |
| Pilotos descartados (piloto 1) | 2 con captura registrada: `piloto01_v3`, descartado de forma explícita en la bitácora (07/11), y `piloto01_v2` (172 conexiones), anterior al rediseño. La bitácora habla de «4º intento» al rediseñar, es decir, un intento anterior sin captura registrada (no verificable) |
| Pilotos válidos (`piloto_v4` a `piloto_v9`) | 6: v4–v6 con netem por minuto (evidencia del cambio a 15 s, fuera de la evaluación) y v7–v9 con netem cada 15 s (piloto superado el 08/11) |
| Definitivas (`def_1` a `def_8`) | 8 |
| Intentos descartados de las definitivas | 6: def_1 ×3, def_2 ×1, def_3 ×1, def_5 ×1, todos por fallo técnico u error de operación y repetidos con la misma semilla y el mismo atacante |
| Conexiones totales (conn.log de Zeek, todas las clases y protocolos) | 831.701: definitivas 427.713, pilotos válidos 315.176, pilotos descartados 88.812 |
| Conexiones por clase en las definitivas | ataque 408.813, legítimo 18.886, `sin_datos` 12, `otro` 2 |
| Capturas con SHA-256 | 16 de 16. Hoy se han recalculado los 16 y coinciden con `ejecuciones_fase2.csv` |

**Commits de prerregistro (criterio: el mensaje del commit lleva «prerregistro»), 6 en total:**

| hash | fecha | mensaje |
|---|---|---|
| dc43a6d | 2026-11-03 15:28 | Apartado 1: prerregistro (métrica, N\*, IC95 y conjuntos de atributos) |
| 6798f92 | 2026-11-08 12:27 | Prerregistro de las 8 ejecuciones definitivas de LOIC |
| 1daa7a5 | 2026-11-09 16:06 | Diseño del análisis definitivo (prerregistro) |
| fa76b6f | 2026-11-09 16:06 | Prerregistro: estabilidad de N\*, RF en N\* y sensibilidad pendiente de fórmula |
| 2b2017b | 2026-11-09 16:35 | Prerregistro: método de muestreo, cálculo del MCC y sensibilidades |
| 6c499ed | 2026-11-19 13:23 | Prerregistro de los análisis posteriores del 19/11 (puntos 1, 2 y 3) |

Con otro criterio el número cambia, y conviene decir cuál se usa en la memoria: se suman 2 commits «Registrar hash del prerregistro» (dc9cfe9 y 1d225bf, ambos del 09/11) y, si se cuentan las decisiones fijadas antes de ejecutar que no llevan esa palabra en el mensaje, c304883 (26/10, decisiones D1–D6 del barrido «antes de ejecutar nada»), 157f3c9 (07/11, regla del piloto) y 47aefe0 (07/11, luz verde a v7–v9).

**Semilla de `legit_mix.ps1`: no usa.** Todas las aleatorizaciones son `Get-Random` sin `-SetSeed` (tipo de patrón, ruta, número de URLs, ráfaga y pausa). Las dos copias (`prueba_fase1/` y `lab/clients/`) son idénticas. El tráfico legítimo no es reproducible entre ejecuciones; lo único con semilla es netem (2001–2008) y el muestreo 1:1 (42). Es coherente con que el contador de invocaciones del script varíe entre 2.309 y 2.505.

**SHA-256** de las salidas (en `results/def_loo_p1/`, saltos de línea LF; los árboles en texto de `arboles/` quedan cubiertos por `p1_arboles_*.csv`):

| fichero | SHA-256 |
|---|---|
| control_comportamiento_n3_n4.csv | c1496aa4330a0a30dc8f70bbce75c558d6a922922199983c9a85bdba2a305419 |
| p1_arboles_comportamiento_orig_bytes_n4.csv | 7704b9386267aa996e1639cceebb3dade93a62757cc7bdfee302c0d75e8cd1c9 |
| p1_arboles_comportamiento_resto_n7.csv | e0894614c764eb797d7d15481c2844a01b901fc6bdcb3ae68729fa763d2ca355 |
| p1_ic95.csv | d2d6b9ad2dd893805b3cc8dbcaf87da9cdf82555c5bd49c8d5dd601b30995713 |
| p1_loo_por_ejecucion.csv | defb6d591b48eb982cbadf94658c23d57960c86b547c903279266e9e489d31fe |
| p1_loo_union.csv | ea9492760a2b55fa776f1fa72010e6ed9d0628586de661332bfa31cba0ebe569 |
| p1_nstar.csv | 6cf027cdb98f4c904fc80b4a290ccae6f6672e4b7a87939326484f322ad0e79c |
| p1_tabla_arboles.csv | 22f9fb3af178bbd9b15f41cf70dfeeacda2aed32cf9f01fdb0a602f64821ee49 |
| p1_tabla_mcc_por_n.csv | 0de22133ae2b31bb08e92145148dd212a340b18061e102d7107f9398ef0828b7 |
| p1_tabla_nstar.csv | 7c9fd343918218ffb55057df82af5194e72c6089c89e9312f440f537f0974a0b |
| p1_tamanos.csv | 517b27d9ac2f6b70d93aeef4fd418082f0cea322a85756ac5a73af6800b22c72 |
| recuentos_ejecuciones.csv | 51d6e4c43dcc01881454aaec3dbd87f696ea2a9dc073678f9fcd3b52fe59149c |
| tabla_tamano_paquetes_1a6.csv | 42f392f94d1360f86b06cee6e6538945d9f8236025bf02e842809794746960bb |
| tabla_tamano_paquetes_1a6_control.csv | 105227ff2a1f7f5f8a392fe580812f790e395553395ea9c051a723cce7fdc1a7 |
| tabla_tamano_paquetes_1a6_por_ejecucion.csv | aef5a42e95dc88e2e14498b896ba9524fe48417dbfd61ba866920c16e46a44ed |
| p1_tabla_arboles.md | c359c6712f9109dc35cb9075e2ec631c0e332cd87bddec1ce2b9d8e25c75b630 |
| p1_tabla_mcc_por_n.md | d9ed1e850d2826357ab55ac9f622d3a7869342d24a201538e61218a2a601ed63 |
| p1_tabla_nstar.md | 8e4339de1d68eacf9e860ca71dddfc34b909732f634058800313b6565183fb26 |
| tabla_tamano_paquetes_1a6.md | ef79709f692b47b0057df386a7e4d116836d4cdb08e728f9b5acbc2aea68cb0a |
| tabla_tamano_paquetes_1a6_por_ejecucion.md | 27a6bba870f5fd39f5c455d0a133abd71809a97bffac04992910ec13bfbdc4db |
| log_analisis_p1.txt | 80f0f48601a47ba007776f669e4a509ceae68ee09c8a8aa9be240d75712b2609 |

## 2026-11-19 — EXPLORATORIO POSTERIOR: por qué N\* = 7 sin `orig_bytes` (decisión de Dirección, 19/11)

Análisis descriptivo sobre los datos que ya existen (def_1–def_8, pcaps truncados a N = 8 y tshark 3.6.2, sin leer la carga útil). **No forma parte del prerregistro, es posterior a los resultados y no cambia ningún resultado.** Código: `src/validation/secuencias_p1.py` (reutiliza `tabla_paquetes_p1.py`, ahora parametrizado por N). Salidas en `results/def_loo_p1/exploratorio_n7/`. Mismos controles que el punto 1: 408.813 flujos de ataque y 18.886 legítimos emparejados 1:1 con el conn.log.

### a) Secuencias más frecuentes de los paquetes 1 a 8 (C = cliente/origen, S = servidor/respuesta, número = carga TCP en bytes)

| clase | rango | secuencia | flujos | % |
|---|---|---|---|---|
| ataque | 1 | C0 S0 C0 C137 S0 S238 C0 S0 | 71.592 | 17,5 |
| ataque | 2 | C0 S0 C0 C130 S0 S238 C0 S0 | 71.561 | 17,5 |
| ataque | 3 | C0 S0 C0 C130 C0 S0 S238 S0 | 62.189 | 15,2 |
| ataque | 4 | C0 S0 C0 C137 C0 S0 S238 S0 | 61.868 | 15,1 |
| ataque | 5 | C0 S0 C0 C137 S0 C0 S238 S0 | 20.214 | 4,9 |
| ataque | suma de las 5 | (86 secuencias distintas en total) | 287.424 | 70,3 |
| legítimo | 1 | C0 S0 C0 C84 S0 S235 S76 C0 | 2.731 | 14,5 |
| legítimo | 2 | C0 S0 C0 C85 S0 S243 S37 C0 | 2.727 | 14,4 |
| legítimo | 3 | C0 S0 C0 C89 S0 S238 S402 C0 | 2.717 | 14,4 |
| legítimo | 4 | C0 S0 C0 C75 S0 S238 S491 C0 | 2.685 | 14,2 |
| legítimo | 5 | C0 S0 C0 C81 S0 S249 S43 C0 | 2.678 | 14,2 |
| legítimo | suma de las 5 | (34 secuencias distintas en total) | 13.538 | 71,7 |

Fichero: `sec_paquetes_1a8_top5_por_clase.csv/.md`. Tras el SYN, el SYN-ACK y el ACK, los dos extremos hacen lo mismo: la petición del cliente y su ACK del servidor. La diferencia está en la respuesta: el ataque (`HEAD`) recibe **un** paquete de datos con 238 B; el legítimo (`GET`) recibe **dos**: primero un paquete de cabeceras (235 a 249 B) y después otro con el cuerpo (37 a 491 B).

### b) MCC por N de {resp_bytes, orig_pkts, resp_pkts}, método principal (unión + IC t(7))

| N | MCC medio [IC95] | desviación típica |
|---|---|---|
| 4 | 0,093 [0,083; 0,103] | 0,012 |
| 5 | 0,495 [0,487; 0,504] | 0,010 |
| 6 | 0,584 [0,579; 0,590] | 0,007 |
| 7 | 1,000 [1,000; 1,000] | 0,000 |
| 8 | 1,000 [1,000; 1,000] | 0,000 |

(Fichero `resto_mcc_n4_a_8.csv/.md`, tomado de `p1_ic95.csv`.)

### c) ¿Cabeceras y cuerpo en paquetes distintos? ¿En qué posición llega el cuerpo?
**Sí.** En los pcaps de las 8 ejecuciones, capturados en la interfaz del servidor, el servidor nginx envía en el legítimo las cabeceras y el cuerpo en **dos paquetes TCP distintos** (fichero `datos_servidor_por_clase.csv/.md` y `datos_servidor_posiciones.csv`):
- **Cabeceras:** primer paquete con datos del servidor, carga de 235, 238, 243 o 249 B, en la posición 6 de la conexión en 18.860 de los 18.886 flujos legítimos (en los otros 26, en la 5).
- **Cuerpo:** segundo paquete con datos del servidor, de 37, 43, 76, 376, 380, 402 o 491 B, en la **posición 7** en 18.860 de 18.886 (en los otros 26, en la 6). Esos siete tamaños son exactamente los de los siete ficheros de `lab/nginx/site/` (`datos.json` 37, `app.js` 43, `style.css` 76, `contacto.html` 376, `documentos.html` 380, `productos.html` 402, `index.html` 491).
- Un tercer paquete con datos aparece solo en 4 flujos legítimos.
- **Ataque (`HEAD`, sin cuerpo):** un único paquete con datos del servidor, de 238 B siempre, en la posición 6 (47,1 %), 7 (50,9 %), 5 (1,0 %), 4 (0,4 %) u 8 (0,6 %), según se intercale el ACK del servidor.

**Lectura.** Con N ≤ 6 el `resp_bytes` de un flujo legítimo solo contiene las cabeceras (≈238 B), que se parecen a la respuesta del ataque (238 B), y los flujos de ataque con la respuesta aún por llegar tienen 0: por eso el MCC de {resto} es parcial (0,09 a 0,58). Con **N = 7** el cuerpo ya ha llegado en todos los flujos legítimos (en la posición 6 o 7) y `resp_bytes` pasa a ser la suma de cabeceras y cuerpo, siempre por encima de 238 B (p. ej. 238 + 491 = 729 B), mientras que el ataque queda en ≤ 238 B: el árbol `resp_bytes <= 238` separa las clases sin error y el MCC pasa a 1,000. Así que N\* = 7 sin `orig_bytes` es la posición del paquete de cuerpo de la respuesta legítima, y no un patrón de volumen o de paquetes. Con `orig_bytes` en el conjunto, el modelo ya separa en N = 4, porque la petición del cliente (130–138 B frente a 75–90 B) llega en el paquete 4.

**Configuración de nginx (leída el 19/11 de la imagen `lab-nginx:1`, ID `a650021c91f8`, con `docker run --rm lab-nginx:1 cat /etc/nginx/nginx.conf`):** el repositorio no tiene `nginx.conf` (`lab/nginx/Dockerfile` solo copia el sitio sobre `nginx:alpine@sha256:785835ea…`); el de la imagen base trae `sendfile on;` y `#tcp_nopush on;` comentada (es decir, desactivada) y `#gzip on;` también comentada, y `/etc/nginx/conf.d/default.conf` sirve `/usr/share/nginx/html` sin más directivas. Con `sendfile` activo y `tcp_nopush` desactivado, nginx escribe las cabeceras y después envía el fichero con `sendfile`, en paquetes distintos (con `tcp_nopush on` los agruparía): es coherente con lo observado en las capturas, pero la configuración no demuestra por sí sola la causa, porque no se ha repetido la prueba con `tcp_nopush on`.

**SHA-256** (en `results/def_loo_p1/exploratorio_n7/`, saltos de línea LF):

| fichero | SHA-256 |
|---|---|
| datos_servidor_por_clase.csv | a13608d04f0b363c15e45f78f6b8d2a4abd9d49698d0d0c4e02779fe053579d7 |
| datos_servidor_posiciones.csv | 52c07665fc7273e0024d4cd3b9e137c32c844d1090baf00c3436d6588149511a |
| resto_mcc_n4_a_8.csv | 878307857ae1b1e97509e82c9a869ee3f165fe44ee8a40f7e173f697062e7835 |
| sec_paquetes_1a8_top5_por_clase.csv | 162981c86be968ce0723801f9d306eac375331f951c0f313cc5cbe5a9c71205c |
| datos_servidor_por_clase.md | 77504e023e36e8a041bacf6a98b7d164b51527cda4f2abaab02754ce20875ec6 |
| resto_mcc_n4_a_8.md | d55e83a129e92068a8e10c7497d40a91c3ff1e9c74891d63ad7dc428c1048587 |
| sec_paquetes_1a8_top5_por_clase.md | 2fc6cab51eaa5e3a0f26e81ff8d5a736cf56c3f4db3c8096c76aaf3e66f886e1 |

## 2026-11-19 — Aclaración del prerregistro 6c499ed (antes de la primera ejecución del laboratorio del 20/11)

Dirección pidió comprobar que `6c499ed` cubre los puntos 2 y 3 tal como estaban en el mensaje del 19/11. **No se modifica el texto de `6c499ed`**: esta entrada solo confirma lo cubierto y añade las precisiones que faltaban, en un commit anterior a cualquier ejecución del laboratorio. Las marcadas con (*) quedaron **confirmadas por Dirección el 19/11, tal cual** (puntos 3 y 4 de abajo).

**Cubierto tal como está en el mensaje:** 2a (LOIC frente a Edge sin interfaz) y 2b (inundación con curl frente a `legit_mix.ps1`); 4 ejecuciones cada una; atacante W1, W2, W2, W1; semillas de netem 4001–4004 (2a) y 5001–5004 (2b); 12 minutos con reparto 2/8/2; sin piloto (declarado); modelo ya entrenado = J48 con las 8 definitivas (unión 1:1, semilla 42), N = 4, comportamiento, aplicado a todos los flujos nuevos, con el porcentaje de flujos predichos como ataque por clase; LOO con 4 pliegues e IC con t(3) = 3,182; tasa de SYN cliente→servidor (SYN sin ACK) con ventanas de 100 ms y de 1 s, umbral = máximo de las ventanas sin ataque de las otras ejecuciones, tiempo hasta la detección desde el primer SYN del atacante y falsas alarmas en los periodos solo legítimos, sobre def_1–def_8 y las 4 de 2b.

**Precisiones que faltaban (fijadas aquí, antes de ejecutar nada):**
1. **Etiquetado y truncado de los flujos nuevos.** Misma regla por papel de nodo que en def_1–def_8 (`label_fase2`, ventana real = primera y última conexión del atacante), conn.log de Zeek 9.0.0 sobre el pcap completo, y truncado a N = 4 con el truncador validado. Las conexiones `sin_datos` y `otro` no entran en el porcentaje por clase; se informan aparte.
2. **LOO de 4 pliegues (ii), alcance.** Se hace por separado en cada escenario (2a con sus 4 ejecuciones, 2b con las suyas), con los mismos conjuntos que el 09/11 (comportamiento de cuatro atributos y contexto con N = mín(N, 3)), N = 1–15 y «completo», J48 por defecto, muestreo 1:1 de la unión con semilla 42, MCC desde la matriz y el mismo criterio de N\* (límite inferior del IC95 del comportamiento ≥ 0,90 y superior del contexto < 0,10, para ese N y todos los siguientes), con el IC95 = media ± 3,182·sd/√4.
3. **(\*) [CONFIRMADA por Dirección, 19/11] Reunión de ejecuciones para el umbral de la tasa.** El prerregistro dice «las otras ejecuciones (dejar una fuera)» sin decir cuáles. Se fija: **principal** = las otras 11 ejecuciones del conjunto formado por def_1–def_8 y las 4 de 2b (todas usan `legit_mix.ps1` como tráfico legítimo, así que sus ventanas sin ataque son comparables); **sensibilidad** = solo las otras ejecuciones de la misma familia (7 para LOIC, 3 para 2b). Se informan las dos; la principal es la primera.
4. **(\*) [CONFIRMADA por Dirección, 19/11] Ventana principal de la tasa.** 100 ms es la principal y 1 s la sensibilidad, como se leía en el mensaje de Dirección.
5. **Ventanas sin ataque** (para el umbral) = ventanas enteras fuera del intervalo `ventana_real` de su ejecución; sus recuentos incluyen todos los SYN cliente→servidor de esas ventanas.

## 2026-11-20 — Laboratorio: serie 2b realizada, intento descartado, alarma de arranque y descarte de 2a (hechos)

Registro de lo ocurrido en el laboratorio del 20/11. Solo hechos: no se interpreta ni se ha ejecutado ningún análisis sobre los datos de 2b, a la espera de la confirmación de Dirección. Las horas son UTC (el reloj de las Windows fue igual al de la GNS3 VM).

### Ejecuciones de 2b (inundación con curl frente a `legit_mix.ps1`)
Cuatro ejecuciones válidas, con el atacante W1, W2, W2, W1 y las semillas de netem 5001 a 5004, como en el prerregistro (`6c499ed` y la aclaración `cd6c2e6`). N = 20 procesos curl. Zeek 9.0.0 (`/opt/zeek/bin/zeek -C -r`) sobre el pcap completo, etiquetado por papel de nodo con `label_fase2` como en def_1–def_8 (`src/validation/resumen_2b.py`; salida en `results/ataque2b/`). Cada `netem_log` contiene una sola semilla, la prerregistrada, y 50 a 52 sorteos por interfaz.

| ejecución | atacante | semilla | primer paquete | ventana real (primera y última conexión del atacante) | ataque | legítimo | `sin_datos` | `otro` |
|---|---|---|---|---|---|---|---|---|
| 2b_1 | W1 (10.0.1.10) | 5001 | 11:44:18.018 | 11:46:50.943 – 11:54:12.373 | 26.741 | 2.259 | 0 | 0 |
| 2b_2 | W2 (10.0.2.10) | 5002 | 11:57:40.281 | 12:00:22.158 – 12:07:40.041 | 26.052 | 2.356 | 0 | 1 |
| 2b_3 | W2 (10.0.2.10) | 5003 | 12:15:52.172 | 12:18:25.815 – 12:25:47.229 | 25.688 | 2.389 | 0 | 0 |
| 2b_4 | W1 (10.0.1.10) | 5004 | 12:30:14.084 | 12:32:55.283 – 12:40:14.960 | 26.106 | 2.437 | 0 | 1 |

Las filas `otro` de 2b_2 y 2b_4 son un router solicitation ICMPv6 (fe80::… → ff02::2), como en def_2 y def_5. Las conexiones con SYN de cada nodo coinciden con los SYN contados en la GNS3 VM (atacante 26.741 / 26.052 / 25.688 / 26.106; legítimo 2.259 / 2.356 / 2.389 / 2.437) y la ventana real coincide con el primer y último SYN del atacante.

### Alarma de arranque
El ataque arranca entre 43 y 49 s después del «Inicio» que imprime `atk.ps1`. Causa **probable, no medida**: el arranque de los 20 `Start-Job`. Hay dos referencias para el retraso. (1) Desde el «Inicio» de `atk.ps1` hasta el primer SYN del atacante: 43,9 / 49,0 / 42,8 / 47,3 s (dato de campo; con el «Inicio» y el primer SYN de esta entrada, 2b_2 da 49,2 s: 11:59:33 → 12:00:22,158). (2) Frente a los 2:00 nominales de `ini2.sh`: 32,9 / 41,9 / 33,6 / 41,2 s. **Referencia del protocolo:** el protocolo del 07/11 compara la ventana real con la «hora anotada a mano», y en def_1–def_8 esa comparación se hizo contra los 2:00 y 10:00 nominales (columna «desplazamiento apuntado» del 08/11); por ese precedente la referencia es la nominal, la (2). El «Inicio» de `atk.ps1` es una hora que imprime el script, no una hora anotada a mano. Con cualquiera de las dos referencias, las cuatro ejecuciones superan los 30 s. Frente a lo esperado por `ini2.sh` (inicio a los 2:00 y fin a los 10:00 del primer paquete), la ventana real empieza 32,9 / 41,9 / 33,6 / 41,2 s más tarde y termina −5,6 / −0,2 / −4,9 / +0,9 s respecto a los 10:00 (inicio real a 152,9 / 161,9 / 153,6 / 161,2 s y fin real a 594,4 / 599,8 / 595,1 / 600,9 s del primer paquete). Supera la alarma de 30 s del protocolo del 07/11 en las cuatro ejecuciones (esa regla dice: «hay que revisar esa ejecución antes de usarla»). El etiquetado usa la ventana de la captura, no la hora anotada.

### Intento descartado de 2b_1
Las dos Windows se apagaron a las 11:31 UTC (apagado limpio; causa sin confirmar). La captura y el registro netem de ese intento se conservan como `captura_2b_1_descartada_a.pcap` y `netem_log_2b_1_descartada_a.txt` y **no se analizan**. 2b_1 se repitió con la misma semilla (5001) y el mismo atacante (W1). La fila de `ejecuciones_fase2.csv` lleva la nota «repetición tras intento descartado a».

### Tasa de la inundación
Con N = 20 procesos, la tasa durante el ataque fue de unas 60 conexiones por segundo (conexiones de ataque entre la primera y la última del atacante: 60,6 / 59,5 / 58,2 / 59,4 por segundo en 2b_1 a 2b_4), frente al objetivo de unas 100 peticiones por segundo.

### 2a descartada
Viabilidad de Edge headless como legítimo (`viab_2a_edge_20-11.pcap`): 46 SYN de cliente en 150 s, unas 220 conexiones estimadas en 12 min frente a las unas 1.000 exigidas (mínimo de 1.000 conexiones legítimas por ejecución, decisión del 07/11). Según esa regla, 2a se descarta. Las filas 2a_1 a 2a_4 de `ejecuciones_fase2.csv` se conservan y quedan marcadas «no realizada (Edge: ~220 conexiones por 12 min)». Se añade a ese CSV una columna `nota` (vacía en las filas anteriores).

### SHA-256
| fichero (en `prueba_fase1/`) | SHA-256 |
|---|---|
| captura_2b_1.pcap | ece184065fec49090c5920b9006054d09d9a6bc218fd36a0075b48ecf58f13a3 |
| captura_2b_2.pcap | cdd8c1f37a1b592c759bc167a046e9e21eedb0e569b3b5fdf5e560c617391f83 |
| captura_2b_3.pcap | 50e7e960485f7821d2fc943f6cd73bad09d061d9babdb9ea8ef61e48d669cfff |
| captura_2b_4.pcap | 2ab4c9e3455abcf51e45ac446f8e6c59bb8aac8d718c709f7426b5cabf09793c |
| netem_log_2b_1.txt | 96b65624f7e7ead4b7a9529492a7619f6e1e6967f21ea6f3fd85bce80fe27d8b |
| netem_log_2b_2.txt | 6a1f02eac7049b299818c28bb0c07ff61359473ebb142b722b4ea56d11cf8c21 |
| netem_log_2b_3.txt | 0bd0e53819cb2f3eab6ee213d30851497d4fbac39586e77ec53db808844b7303 |
| netem_log_2b_4.txt | 872b87df5cf90ef0fe3a453f9463906a30c0a7d7ea135cd33fc6646ed34caee7 |
| captura_2b_1_descartada_a.pcap (descartada, no se analiza) | 65d91c1f196a2e7f5f6a68c4b6b8ce0627be4d22a695a610f2264400a807db2a |
| netem_log_2b_1_descartada_a.txt (descartada) | 5429fc31bd644915b0d3a3dbacbe0ae2c538e020fcef2c82548944f18b5e604a |
| viab_2a_edge_20-11.pcap (viabilidad de 2a) | 75c2026049ef2a2c9ffb150d485570be5a41c291af94f680aa5d9645e7042837 |

Salidas de `src/validation/resumen_2b.py` (en `results/ataque2b/`):

| fichero | SHA-256 |
|---|---|
| resumen_etiquetado_2b.csv | 128352da24d67f95b450a578e0d20f5f11e8b820cb833edba952e0954226b2eb |
| resumen_etiquetado_2b_numerico.csv | 4142f2c35aab2fdd8f13ada8f2c62e5849f0e4a3d56257581d57d077225ff7a6 |
| resumen_etiquetado_2b.md | 2403b22f8cea2505a93d9a921d25d336e158288fdc3aa5b65094feef40b677e6 |

## 2026-11-20 — Serie 2b: datos de campo y comprobaciones previas a los análisis (hechos)

Datos de campo aportados por el operador y comprobaciones hechas antes de ejecutar los análisis prerregistrados. Las horas son UTC: **el reloj de las Windows fue igual al de la GNS3 VM**. (El 08/11, en def_1–def_8, las Windows iban con hora de Madrid.)

### Scripts que se ejecutaron
| en las Windows | fichero del repositorio | tamaño | SHA-256 |
|---|---|---|---|
| `atk.ps1` (2.827 B en W1 y en W2) | `lab/clients/ataque2b_curl.ps1` (commit `b5ffb23`) y copia de `prueba_fase1/` | 2.827 B | `f1e0b782a1eba71a0047d7650a2386abecd7bda75c3ceb43931e912d22b77728` |
| `legit.ps1` (996 B) | `lab/clients/legit_mix.ps1` y copia de `prueba_fase1/` | 996 B | `1b9787f27f9399c38812c0f0ce5f239ebe8f68ab9254b1e08a99937d79a16a86` |

Los tamaños coinciden con los de las Windows y los hash de las copias de `prueba_fase1/` y del repositorio son idénticos (el de `legit_mix.ps1` es el esperado, el mismo que el de la entrada del 08/11). Del contenido de las copias de las Windows solo consta el tamaño.

**N = 20 procesos curl:** se fijó el 20/11 tras la calibración y antes de la primera ejecución, y se registra en el repositorio después, rellenando la cabecera de `lab/clients/ataque2b_curl.ps1` (que se ejecutó con el valor en blanco; el hash de arriba es el de esa versión).

### Calibración de N (W1, `atk.ps1`)
| N | duración pedida | peticiones | tiempo real | tasa |
|---|---|---|---|---|
| 10 | 60 s | 1.958 | 66 s | 29,9/s |
| 30 | 60 s | 0 | 89 s | — |
| 20 | 120 s | W1 5.108; W2 5.090 | W1 127 s; W2 128 s | W1 40,2/s; W2 39,8/s |

Se eligió N = 20.

### Ejecuciones de 2b: horas de `atk.ps1` y generador legítimo
| ejecución | Inicio | Fin | peticiones | invocaciones aproximadas de `legit_mix.ps1` |
|---|---|---|---|---|
| 2b_1 | 11:46:07 | 11:54:11 | 26.741 | 2.343 |
| 2b_2 | 11:59:33 | 12:07:36 | 26.052 | 2.389 |
| 2b_3 | 12:17:43 | 12:25:45 | 25.688 | 2.405 |
| 2b_4 | 12:32:08 | 12:40:09 | 26.106 | 2.454 |

Las peticiones de `atk.ps1` coinciden con las conexiones de ataque de Zeek.

### Intento descartado de 2b_1: datos recogidos
- Captura de ese intento: de 11:19:31 a 11:31:44 UTC.
- W1 arrancó a las 10:31. Su registro de eventos marca «Event log service was stopped» a las 11:31: apagado limpio, sin aviso de apagado inesperado en el arranque siguiente.
- La GNS3 VM no se reinició y el registro del kernel no muestra OOM.
- **Hipótesis sin comprobar:** apagado cada hora por licencia de evaluación. La licencia no se ha comprobado.
- Reinicio de W1 y W2 antes de la ejecución 3: sí. La ejecución 4 corrió de 12:30 a 12:42 sin apagado.

## 2026-11-20 — Resultados de la serie 2b (análisis prerregistrados en `6c499ed`, `cd6c2e6` y `83776a7`)

Ejecutados por orden de Dirección (20/11), tal como están prerregistrados, sin añadir ningún análisis, umbral ni variante. Dirección confirmó **t(0,975; 3) = 3,182446** (seis decimales, como el 2,364624 del 09/11). Se informa sin interpretar. Los cambios previos a ejecutar (hashes de los scripts, N = 20 y datos de campo) se commitearon antes en `312b975`. Código: `src/validation/truncar_2b.py`, `analisis_2b.py` y `tasa_syn.py`; se añadieron `3: 3.182446` a `T_975` de `analisis_loo.py` y las ejecuciones 2b a `EJECUCIONES` de `piloto_contexto_n.py`. Salidas en `results/ataque2b/`. Los conn.log truncados (N = 1–15) salen del truncador validado y de Zeek por ocurrencia, igual que en def_1–def_8.

### (i) «Modelo ya entrenado»
J48 entrenado con las 8 definitivas (unión 1:1, semilla 42: 37.772 filas, 18.886 de cada clase), N = 4, comportamiento (`orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`), aplicado a todos los flujos de cada ejecución de 2b, sin muestrear. Árbol obtenido (salida de Weka, `modelo_ya_entrenado_weka_salida_2b_1.txt`): `orig_bytes <= 90` → BENIGN, `orig_bytes > 90` → DDoS, 2 hojas.

| Ejecución | Flujos de ataque | Flujos legítimos | Ataque predicho como ataque (%) | Legítimo predicho como ataque (%) | sin_datos (aparte) | otro (aparte) |
|---|---|---|---|---|---|---|
| 2b_1 | 26741 | 2259 | 0,0 (0 de 26741) | 0,0 (0 de 2259) | 0 | 0 |
| 2b_2 | 26052 | 2356 | 0,0 (0 de 26052) | 0,0 (0 de 2356) | 0 | 1 |
| 2b_3 | 25688 | 2389 | 0,0 (0 de 25688) | 0,0 (0 de 2389) | 0 | 0 |
| 2b_4 | 26106 | 2437 | 0,0 (0 de 26106) | 0,0 (0 de 2437) | 0 | 1 |

Control de la tubería (no es un análisis): el ARFF de prueba de 2b_1 tiene 29.000 filas (26.741 DDoS y 2.259 BENIGN) y valores no degenerados: `orig_bytes` de 75 a 90 (7 valores distintos), `orig_pkts` de 2 a 3, `resp_pkts` de 1 a 2 y `resp_bytes` 0.

### (ii) LOO de 4 pliegues (las 4 ejecuciones de 2b)
Mismos conjuntos que el 09/11 (comportamiento de cuatro atributos y contexto con N = mín(N, 3)), N = 1–15 y «completo», J48 por defecto, muestreo 1:1 de la unión con semilla 42, MCC desde la matriz, IC95 = media ± 3,182446·sd/√4, y el mismo criterio de N\* (variante principal). **N\* = no definido**: en «completo» el límite inferior del IC95 del comportamiento (0,247) no llega a 0,90 y el límite superior del contexto (0,257) no es menor que 0,10. Diferencia máxima entre el MCC de Weka y el de la matriz: 0,00037 (límite 0,001). Pliegues con MCC no definido (= 0): comportamiento, 4 de 4 en N = 1 a 6 y 3 de 4 en N = 7 y 8; contexto, 4 de 4 en N = 1 y 2.

| N | Comportamiento: media [IC95] | Contexto: media [IC95] |
|---|---|---|
| 1 | 0,000 [0,000; 0,000] | 0,000 [0,000; 0,000] |
| 2 | 0,000 [0,000; 0,000] | 0,000 [0,000; 0,000] |
| 3 | 0,000 [0,000; 0,000] | 0,094 [−0,069; 0,257] |
| 4 | 0,000 [0,000; 0,000] | 0,094 [−0,069; 0,257] |
| 5 | 0,000 [0,000; 0,000] | 0,094 [−0,069; 0,257] |
| 6 | 0,000 [0,000; 0,000] | 0,094 [−0,069; 0,257] |
| 7 | 0,001 [−0,002; 0,004] | 0,094 [−0,069; 0,257] |
| 8 | 0,001 [−0,002; 0,004] | 0,094 [−0,069; 0,257] |
| 9 | 0,270 [0,248; 0,292] | 0,094 [−0,069; 0,257] |
| 10 | 0,270 [0,248; 0,292] | 0,094 [−0,069; 0,257] |
| 11 | 0,267 [0,244; 0,290] | 0,094 [−0,069; 0,257] |
| 12 | 0,266 [0,246; 0,286] | 0,094 [−0,069; 0,257] |
| 13 | 0,267 [0,247; 0,286] | 0,094 [−0,069; 0,257] |
| 14 | 0,267 [0,247; 0,286] | 0,094 [−0,069; 0,257] |
| 15 | 0,267 [0,247; 0,286] | 0,094 [−0,069; 0,257] |
| completo | 0,267 [0,247; 0,286] | 0,094 [−0,069; 0,257] |

(Salidas: `loo/loo_2b_j48.csv` con la matriz de cada pliegue, `loo/loo_2b_ic95.csv`, `loo/loo_2b_nstar.csv`, `loo/loo_2b_tamanos.csv` y `loo_2b_mcc_por_n.csv/.md`.)

### (iii) Tasa de SYN (def_1–def_8 y las 4 de 2b)
SYN cliente→servidor (bandera SYN sin ACK, destino 10.0.100.10) extraídos con tshark. Definiciones del prerregistro y de la aclaración. **Precisiones operativas fijadas al implementar** (el texto prerregistrado decía «alineadas a múltiplos de su duración en tiempo de captura»): las ventanas se cuentan desde el primer paquete de cada pcap y solo se usan las ventanas completas; el periodo de ataque es `ventana_real` de `label_fase2`; una ventana solo legítima es la que queda entera fuera de ese intervalo; la detección es la primera ventana que se solapa con el periodo de ataque y tiene recuento estrictamente mayor que el umbral, con la alarma al cierre, y el tiempo se mide desde el primer SYN del atacante. Control: los SYN totales coinciden con las conexiones de Zeek (50.810; 60.108; 50.772; 50.566; 56.332; 52.546; 52.240; 54.329 en def_1–def_8, con 52.554 conexiones en def_6 porque sus 8 `sin_datos` son FIN sueltos sin SYN; 29.000; 28.408; 28.077; 28.543 en 2b_1–2b_4).

**Ventana de 100 ms, umbral con las otras 11 ejecuciones (principal):**

| ejecución | umbral (SYN/ventana) | ventanas solo legítimas | falsas alarmas | detectada | tiempo hasta la detección (s) |
|---|---|---|---|---|---|
| def_1 | 6 | 2125 | 0 | si | 1,815 |
| def_2 | 6 | 2304 | 0 | si | 0,103 |
| def_3 | 6 | 2414 | 0 | si | 1,805 |
| def_4 | 6 | 2568 | 0 | si | 3,160 |
| def_5 | 6 | 2128 | 0 | si | 2,114 |
| def_6 | 6 | 2320 | 0 | si | 2,376 |
| def_7 | 6 | 2499 | 0 | si | 0,187 |
| def_8 | 6 | 2417 | 0 | si | 1,349 |
| 2b_1 | 6 | 2672 | 0 | si | 22,775 |
| 2b_2 | 6 | 2770 | 0 | si | 17,323 |
| 2b_3 | 6 | 2750 | 0 | si | 16,057 |
| 2b_4 | 6 | 2791 | 0 | si | 17,200 |

**Ventana de 100 ms, umbral con las ejecuciones de la misma familia (7 para LOIC, 3 para 2b):**

| ejecución | umbral (SYN/ventana) | ventanas solo legítimas | falsas alarmas | detectada | tiempo hasta la detección (s) |
|---|---|---|---|---|---|
| def_1 | 6 | 2125 | 0 | si | 1,815 |
| def_2 | 6 | 2304 | 0 | si | 0,103 |
| def_3 | 6 | 2414 | 0 | si | 1,805 |
| def_4 | 6 | 2568 | 0 | si | 3,160 |
| def_5 | 6 | 2128 | 0 | si | 2,114 |
| def_6 | 6 | 2320 | 0 | si | 2,376 |
| def_7 | 6 | 2499 | 0 | si | 0,187 |
| def_8 | 6 | 2417 | 0 | si | 1,349 |
| 2b_1 | 6 | 2672 | 0 | si | 22,775 |
| 2b_2 | 6 | 2770 | 0 | si | 17,323 |
| 2b_3 | 6 | 2750 | 0 | si | 16,057 |
| 2b_4 | 6 | 2791 | 0 | si | 17,200 |

**Ventana de 1 s, umbral con las otras 11 ejecuciones:**

| ejecución | umbral (SYN/ventana) | ventanas solo legítimas | falsas alarmas | detectada | tiempo hasta la detección (s) |
|---|---|---|---|---|---|
| def_1 | 15 | 211 | 0 | si | 1,115 |
| def_2 | 15 | 229 | 0 | si | 0,403 |
| def_3 | 15 | 241 | 0 | si | 0,605 |
| def_4 | 14 | 255 | 1 | si | 1,360 |
| def_5 | 15 | 211 | 0 | si | 1,114 |
| def_6 | 15 | 231 | 0 | si | 0,676 |
| def_7 | 15 | 249 | 0 | si | 0,987 |
| def_8 | 15 | 241 | 0 | si | 0,749 |
| 2b_1 | 15 | 265 | 0 | si | 4,075 |
| 2b_2 | 15 | 276 | 0 | si | 1,123 |
| 2b_3 | 15 | 273 | 0 | si | 9,357 |
| 2b_4 | 15 | 278 | 0 | si | 5,800 |

**Ventana de 1 s, umbral con las ejecuciones de la misma familia:**

| ejecución | umbral (SYN/ventana) | ventanas solo legítimas | falsas alarmas | detectada | tiempo hasta la detección (s) |
|---|---|---|---|---|---|
| def_1 | 15 | 211 | 0 | si | 1,115 |
| def_2 | 15 | 229 | 0 | si | 0,403 |
| def_3 | 15 | 241 | 0 | si | 0,605 |
| def_4 | 14 | 255 | 1 | si | 1,360 |
| def_5 | 15 | 211 | 0 | si | 1,114 |
| def_6 | 15 | 231 | 0 | si | 0,676 |
| def_7 | 15 | 249 | 0 | si | 0,987 |
| def_8 | 15 | 241 | 0 | si | 0,749 |
| 2b_1 | 14 | 265 | 0 | si | 4,075 |
| 2b_2 | 14 | 276 | 0 | si | 1,123 |
| 2b_3 | 14 | 273 | 0 | si | 8,357 |
| 2b_4 | 12 | 278 | 1 | si | 1,800 |

**SHA-256** de las salidas (en `results/ataque2b/`, saltos de línea LF):

| fichero | SHA-256 |
|---|---|
| loo_2b_mcc_por_n.csv | e8eef761800d545fa67bb11daeb0f0dbd54fddc8b9f94242ec14b067d397423b |
| modelo_ya_entrenado.csv | a0c6e18bceb6aa98d3651a2b457d9d3bb75288863c4bb94af170ded01ca12f76 |
| modelo_ya_entrenado_numerico.csv | 342ca1635055f338b642b4a0449b2d6ffd7aede15a533e8ae3aa86e3c06c25d1 |
| resumen_etiquetado_2b.csv | 128352da24d67f95b450a578e0d20f5f11e8b820cb833edba952e0954226b2eb |
| resumen_etiquetado_2b_numerico.csv | 4142f2c35aab2fdd8f13ada8f2c62e5849f0e4a3d56257581d57d077225ff7a6 |
| tasa_syn.csv | b745a3d10a3a0d5c5e9bf2f0fb9499f21d797d3feedd6860c1157d5b71784290 |
| tasa_syn_numerico.csv | 801a64a5fa8024aea628eca37bedc166e007df7a37bf063beaaca21f1b94a56e |
| loo_2b_mcc_por_n.md | 4faa65ff09e55eaa226829875d85d26569aa0bb2815bee05d6b534b1eed0a23c |
| modelo_ya_entrenado.md | ab47a99fdf4f0e03ed72ec21b579c804b59ddd4022e24ba4ec20de6183cf42e8 |
| resumen_etiquetado_2b.md | 2403b22f8cea2505a93d9a921d25d336e158288fdc3aa5b65094feef40b677e6 |
| tasa_syn.md | b1cfc5d8eeda6c64d61be82fb8995be3512b06bab88e68db904cc3fa2a7e0125 |
| modelo_ya_entrenado_weka_salida_2b_1.txt | 08afe98473f18cba0ff1bc4cbe47e86de80dc99a2d3d1eb5396757a89c65c7eb |
| loo/loo_2b_ic95.csv | abfbb5b3ab5afb17af1ad4cc097e989ea58daa39152071deaa692eb2c72b17b0 |
| loo/loo_2b_j48.csv | b76390b9c5842ed2e463086912eec9aa86ac28257f29b2b6dcf721f1d57cafe0 |
| loo/loo_2b_nstar.csv | 4d78280f99fc83fa607d04c874755f6ef83007fca625a0bcc647ab164640ed02 |
| loo/loo_2b_tamanos.csv | 527607e5fa3ce4d406eef9c349df72ca2f070e13b8bd0efc8d418205ca8a05fe |

## 2026-11-20 — PRERREGISTRO: análisis descriptivo de la captura de viabilidad de 2a (Edge legítimo), antes de ejecutarlo

Ordenado por Dirección (20/11). Se registra y se commitea **antes de ejecutar nada**. Es un análisis **descriptivo**: una sola captura de la prueba de viabilidad de 2a, con pocos flujos. **No sustituye a la serie 2a, que no se ejecutó** (descartada por el número de conexiones de Edge, ~220 por 12 min; ver la entrada de descarte de 2a), y no entra en ningún LOO, IC ni N\*.

- **Datos.** `prueba_fase1/viab_2a_edge_20-11.pcap` (91.607 B, SHA-256 `75c2026049ef2a2c9ffb150d485570be5a41c291af94f680aa5d9645e7042837`; sin versionar, `*.pcap` en `.gitignore`). Tráfico de Edge (156.0.4314.58, legítimo) desde 10.0.1.10, 150 s. No es una serie.
- **Modelo.** El mismo J48 de (i) «modelo ya entrenado» de 2b: 8 definitivas, unión 1:1 con semilla 42, N = 4, solo comportamiento (`orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`). Se reutiliza el ARFF de entrenamiento de (i), `prueba_fase1/loeo_analisis_2b/modelo8_n4_train.arff` (SHA-256 `513d1a335323cb9e1b6bdfce146dc64a9473930ff5294786ca9fb529cb44580e`), con J48 por defecto de Weka 3.8.6.
- **Procedimiento (igual que en (i)).** Zeek (`-C -r`, vía WSL) sobre el pcap completo como referencia; truncado a N = 4 con el truncador validado y Zeek por ocurrencia; emparejamiento con la referencia; Weka con `-t` (entrenamiento) y `-T` (prueba), sin muestrear la prueba.
- **Etiquetado por nodo.** Legítimo = origen 10.0.1.10 hacia el puerto de destino 80. Cualquier otro origen, o 10.0.1.10 hacia otro puerto, se cuenta **aparte** («otro») y no entra en el porcentaje. No hay atacante en esta captura.
- **Se informa.** (1) Nº de flujos (legítimos, y los «otro» aparte). (2) % de flujos legítimos predichos como ataque (con el recuento absoluto). (3) Distribución de `orig_bytes` a N = 4 en los flujos legítimos: mínimo, mediana y máximo.
- **No se añade** ningún otro análisis, umbral, variante ni gráfico. Sin interpretar. Sin push.
- **Código** (se commitea con los resultados): `src/validation/viab_2a_modelo.py`; la ejecución se registra en `EJECUCIONES` de `piloto_contexto_n.py` como `viab_2a` (conn.log de referencia en `prueba_fase1/zeek_viab_2a_edge/`).

## 2026-11-20 — Resultados del análisis descriptivo de la captura de viabilidad de 2a (prerregistrado en `7c2d353`)

Ejecutado tal como está prerregistrado, sin añadir nada. **Descriptivo: una sola captura de 150 s y pocos flujos; no sustituye a la serie 2a, que no se ejecutó.** Código: `src/validation/viab_2a_modelo.py` (y la entrada `viab_2a` de `EJECUCIONES` en `piloto_contexto_n.py`). Salidas en `results/viab_2a/`. Se informa sin interpretar.

- **Flujos.** 46 legítimos (10.0.1.10 hacia el puerto 80) y 1 «otro» aparte (un ICMPv6 desde `fe80::30e8:49ff:fef0:9587` hacia `ff02::2`). Emparejamiento del truncado a N = 4: 47 de 47.
- **Modelo (el de (i); árbol `orig_bytes <= 90` → BENIGN, `> 90` → DDoS).** Predichos como ataque: **27 de 46 (58,7 %)**; predichos como legítimo: 19 de 46 (41,3 %).
- **`orig_bytes` a N = 4 (flujos legítimos).** Mínimo 0, mediana 385, máximo 463. Valores: 0 (19 flujos), 322 (4), 448 (4), 454 (3), 457 (3), 458 (3), 461 (3), 462 (4), 463 (3).
- **Hecho para el registro.** Los 19 flujos con `orig_bytes` = 0 a N = 4 también tienen `orig_bytes` = 0 en el conn.log completo (estado `SF`); en el conn.log completo, los 46 flujos legítimos van de 0 a 1.221 `orig_bytes` (mediana 455,5).

SHA-256 de las salidas (`results/viab_2a/`): `viab_2a.csv` `7b2b37e60e8ea4d65d5a36510c24bc68e1d5ad02410b50d0734581e5a69c0fc1`; `viab_2a_weka_salida.txt` `d6b0d4f751e0a57940a04564d94b068374d27ab8d463cce75bee1136db67c61a`. Sin push.

## 2026-11-20 — EXPLORATORIO POSTERIOR (dos comprobaciones pedidas por Dirección tras ver los resultados; solo hechos medidos)

**Declaración.** Estas dos comprobaciones **no están prerregistradas**: se piden y se hacen **después de ver** los resultados de la captura de viabilidad de 2a (`20e2f7c`) y de la serie 2b (`564d9ff`). Son exploratorias, no cambian ningún resultado ni criterio previo y no dan causas. Código: `src/validation/explor_edge_conexiones_vacias.py` y `src/validation/explor_2b_n9.py`.

### 1. Edge (`viab_2a_edge_20-11.pcap`): las 19 conexiones con `orig_bytes` = 0 frente a las 27 con petición
Fuente: conn.log completo de Zeek y tshark sobre el pcap (SYN, FIN, RST y `tcp.len` de cada conexión). Tabla por conexión: `results/viab_2a/edge_conexiones_exploratorio.csv`; pareja más cercana de cada vacía: `edge_vacias_pareja_exploratorio.csv`.
- **Estado, historia y paquetes.** Las 19 vacías: `conn_state` SF y `history` `ShAFf` (4 paquetes del origen, 2 de la respuesta, `resp_bytes` 0) en las 19. Las 27 con petición: SF y `ShADadFf` en las 27; 6 a 10 paquetes del origen y 5 a 10 de la respuesta; `resp_bytes` de 280 a 1.750 (mediana 1.021).
- **Duración.** Vacías: de 0,368 a 8,406 s (mediana 0,817). Con petición: de 0,372 a 8,422 s (mediana 0,826).
- **Cierre.** En las 46 conexiones el primer FIN lo envía el cliente (10.0.1.10); no hay RST. Tiempo desde el SYN hasta ese FIN: en las vacías, de 0,368 a 8,406 s (mediana 0,817), es decir, prácticamente toda la duración de la conexión. En las con petición, de 0,372 a 8,422 s; desde el último paquete con datos hasta el FIN del cliente, de 0,187 a 8,382 s (mediana 0,450). En las vacías no hay paquetes con datos.
- **Momento de apertura.** Cada una de las 19 vacías se abre a 0,0023–0,3189 s (mediana 0,0079 s; solo una, 0,319 s, pasa de 0,04 s) del inicio de una conexión con petición: 12 de las 19 se abren **después** de esa conexión y 7 **antes**. El fin de cada vacía y el de su pareja difieren en menos de 3 ms en las 19 (máximo 2,5 ms; la vacía abierta a 0,319 s de su pareja tiene una duración de 0,854 s frente a 1,173 s de la pareja). Quedan 8 de las 27 conexiones con petición sin ninguna vacía a menos de 0,4 s de su inicio. Al abrirse, la vacía tiene otra conexión de Edge ya abierta en 12 casos (las 12 que se abren después de su pareja) y ninguna en 7 (las que se abren antes).
- No se interpretan estas cifras ni se atribuye una causa.

### 2. Serie 2b: salto del MCC de comportamiento en N = 9 (~0,27)
Fuente: `http.log` de Zeek de las 4 ejecuciones (peticiones por conexión = `max(trans_depth)` por `uid`; coincide con el número de filas del `http.log` por conexión en las 4, y no hay filas sin conexión), etiquetas de `label_fase2`, y los ARFF del LOO de 2b ya generados. Tablas: `results/ataque2b/exploratorio_peticiones_por_conexion.csv`, `exploratorio_arboles_n9.csv`, `exploratorio_arbol_n9_2b_k.txt`.
- **Peticiones por conexión, ataque:** en las 4 ejecuciones, todas las conexiones tienen exactamente 1 petición (26.741; 26.052; 25.688; 26.106), 0 con más de 1.
- **Peticiones por conexión, legítimo** (2b_1 / 2b_2 / 2b_3 / 2b_4): conexiones 2.259 / 2.356 / 2.389 / 2.437; con 1 petición 1.917 / 2.030 / 2.103 / 2.110; con más de 1, **342 / 326 / 286 / 327** (2 peticiones: 106 / 91 / 93 / 107; 3: 119 / 119 / 94 / 116; 4: 117 / 116 / 99 / 104); máximo 4 en las 4. Ninguna conexión sin entrada en el `http.log`.
- **Árbol en N = 9** (J48, comportamiento, unión 1:1, semilla 42; la matriz de cada pliegue coincide con `loo_2b_j48.csv`): en los 4 pliegues, una sola división, `orig_bytes <= 90` → **DDoS** y `orig_bytes > 90` → **BENIGN**, 2 hojas (en las 8 definitivas de LOIC la división era `<= 90` → BENIGN y `> 90` → DDoS). Instancias de las hojas en el entrenamiento: pliegue 1, 13.425 (6.243 mal clasificadas) y 939; pliegue 2, 13.215 (6.130) y 955; pliegue 3, 13.109 (6.057) y 995; pliegue 4, 13.054 (6.050) y 954.
- **Matriz de cada pliegue** (TP, FN, FP, TN): 2b_1 2.259, 0, 1.917, 342; 2b_2 2.356, 0, 2.030, 326; 2b_3 2.389, 0, 2.103, 286; 2b_4 2.437, 0, 2.110, 327. Los FP y TN coinciden con el número de legítimas con 1 petición y con más de 1 petición de la ejecución de prueba, respectivamente (coincidencia numérica medida en las 4, sin atribuir causa).

SHA-256: `edge_conexiones_exploratorio.csv` `c329e65d2b0a6e1e6023c7ee2dc04ed3bb9f9dc5520a6d52a26f68440c2ab6e6`; `edge_vacias_pareja_exploratorio.csv` `eda7b3a9cf8d855832c6cfaba2c38faefa99964022b8a5ebcbb0215ed00f8523`; `exploratorio_peticiones_por_conexion.csv` `85ab54745e9b42f088fa5d945f7dc7045f005623260318ead73eed75a8abcb66`; `exploratorio_arboles_n9.csv` `1af0851d52b603a544bd7ce55764755446449c6beec77f2e52a673aa60f3f339`.

## 2026-11-21 — Descriptivo: tiempo hasta el paquete N = 4 (`duration` de los conn.log truncados), por clase

Pedido por Dirección (21/11). **Descriptivo, sin modelos y no prerregistrado** (posterior a los resultados anteriores; no cambia ninguno). Código: `src/validation/tiempo_hasta_n4.py`. Salidas en `results/tiempo_n4/` (`tiempo_n4.csv/.md` con la tabla formateada, `tiempo_n4_numerico.csv` con los valores completos).

**Datos y definiciones.** `duration` de Zeek en el conn.log truncado a N = 4 (tiempo entre el primer y el último paquete del flujo truncado; si el flujo tiene menos de 4 paquetes, es el del flujo completo), en milisegundos. Mediana, p90 (`numpy.percentile`, interpolación lineal) y máximo.
- **LOIC en el laboratorio:** los 8 conn.log truncados `data/zeek/def_k_n4_conn.log`, con el mismo emparejamiento y etiquetado por papel (`label_fase2`) que el resto del análisis; solo las clases ataque y legítimo; las 8 ejecuciones juntas, sin muestrear (408.813 de ataque y 18.886 legítimas, los totales de siempre). Las 3 conexiones de ataque con `orig_bytes` = 0 tienen `duration` vacío en Zeek: cuentan en las 408.813 pero quedan fuera de los percentiles.
- **CICIDS2017:** `data/weka/ddos_n4_clave.csv` (lista base de 154.349 filas sin EXCLUIDO: 94.614 DDoS y 59.735 benignas; las 154.349 con emparejamiento exacto), con la etiqueta de referencia y la `duration` del conn.log truncado a N = 4.

| Conjunto (N = 4) | Clase | Conexiones | Mediana (ms) | p90 (ms) | Máximo (ms) |
|---|---|---|---|---|---|
| LOIC laboratorio, def_1–def_8 | ataque | 408.813 | 53,669 | 90,457 | 1.046,798 |
| LOIC laboratorio, def_1–def_8 | legítimo | 18.886 | 54,898 | 94,329 | 1.010,818 |
| CICIDS2017 | ataque (DDoS) | 94.614 | 2,093 | 24,981 | 1.030,395 |
| CICIDS2017 | benigno | 59.735 | 30,565 | 200,595 | 59.015,776 |

Hechos para el registro: en el laboratorio ninguna conexión tiene menos de 4 paquetes ni `duration` = 0; en CICIDS2017, 12.769 benignas tienen menos de 4 paquetes (la duración es la del flujo completo) y 267 tienen `duration` = 0, y ninguna de ataque. Por ejecución (def_1–def_8), la mediana de ataque va de 47,817 a 61,395 ms y la de legítimo de 42,357 a 66,200 ms (tabla por ejecución en `tiempo_n4.md`). Según la bitácora, netem estuvo activo durante las ejecuciones del laboratorio. No se interpretan las cifras.

SHA-256 (`results/tiempo_n4/`): `tiempo_n4.csv` `3271693c708eae22685911b878a6e17e7e82edd86ababe93d82e31c985ad9fd5`; `tiempo_n4.md` `ef015e445fa0046f77497f120eeb93a81abf18a62041f25c716176a25b80b86a`; `tiempo_n4_numerico.csv` `7692a30c5a28327492de848f965d54cc11bf74117a5ebd20a07e6dce822d6eea`.

## 2026-11-22 — ANÁLISIS POSTERIOR: caracterización de las 8 definitivas (Tabla 13, tercer paquete y TPR con N = 3)

Pedido por Dirección el 22/11 para verificar cifras de la memoria. **Es posterior a los resultados, solo describe y no cambia ningún resultado ni decisión.** Código: `src/analysis/caracterizacion_def.py`. Salidas en `results/caracterizacion/`. Commit `d10e3ab`. Solo lee datos: la salida de tshark se lee por stdout y no se escribe nada en `data/`. El emparejamiento 1:1 con la referencia se cumple en las 8 ejecuciones con N = 6 y con N = 3.

**1. Tabla 13 (Zeek sobre el flujo completo).** Fuente: `prueba_fase1/zeek_def_k/conn.log` y `http.log` (el `conn_log_ref` de `EJECUCIONES`; en `data/zeek/` solo están los truncados), con la clase de `label_fase2`. Todas las filas de la memoria coinciden:

| Fila | Ataque | Legítimo |
|---|---|---|
| Conexiones | 408.813 (48.126–57.807 por ejecución) | 18.886 (2.235–2.481) |
| Peticiones por conexión (máx. `trans_depth` por `uid`) | 1 en todas | 1 en 16.343; 2 en 810, 3 en 895 y 4 en 838 (2.543 con 2 a 4) |
| Método y ruta | HEAD / en las 408.813 | GET a 7 rutas, de 3.350 (`/documentos.html`) a 3.474 (`/productos.html`) |
| User-Agent | 110 distintos, todos Firefox, en cada una de las 8 | `curl/7.55.1`, único en las 8 |
| `orig_bytes` | 130–138, mediana 131 | 75–359, mediana 88, p95 263,75 |
| `resp_bytes` | 238 en todas | 280 (mínimo = p5) – 2.916, mediana 614 |
| Paquetes cliente/servidor | mediana y moda 5/4; mínimo 3/3; máximo 6/13 | mediana 6/5; p95 10/11; máximo 14/16 |
| `duration` | mediana 69,6 ms (p5–p95 17,1–180,8); máximo 71.330 ms | mediana 113,8 ms (32,6–250,6); máximo 1.139 ms |
| `conn_state` | SF 408.810, RSTO 3 | SF 18.883, S1 3 |

Fuera de las dos clases: `sin_datos` SF 4 (def_3) y SHR 8 (def_6); `otro` OTH 2. Invocaciones de `legit_mix` (2.309–2.505): no salen de los datos de red, sino de la columna «N legit_mix» (contador del propio script) de la entrada del 08/11. Las peticiones HTTP legítimas de http.log son 2.838–3.129 por ejecución.

**2. Tercer paquete** (tshark 3.6.2, `tcp.len` y `tcp.flags`, sobre `data/truncados/def_k_n6_occ*.pcap`; paquete k = k-ésimo en orden de fichero):

| Clase | Paquete 3 (siempre del cliente) | Banderas | Flujos |
|---|---|---|---|
| ataque | carga 0 | ACK | 384.205 |
| ataque | carga > 0 | ACK+PSH | 23.031 |
| ataque | carga > 0 | ACK+PSH+FIN | 1.577 |
| legítimo | carga 0 | ACK | 18.858 |
| legítimo | carga > 0 | ACK+PSH | 28 |

- En **24.608 de 408.813** flujos de ataque (**6,0 %**) la petición viaja en el paquete 3, que es el ACK que completa el establecimiento con PSH (y además FIN en 1.577). En el legítimo, 28 de 18.886.
- **Por qué la entrada del 19/11 da 2,2 %:** los 9.141 de `tabla_tamano_paquetes_1a6.md` son los flujos en los que el **paquete 4 es del servidor**, no los que llevan la petición en el paquete 3. De los 24.608 con petición en el paquete 3, en 9.141 el paquete 4 es del servidor y en 15.467 sigue siendo del cliente. En el legítimo, de los 28, en 27 el paquete 4 es del servidor (los 27 de la tabla) y en 1 del cliente. Las dos cifras son correctas; miden cosas distintas.

**3. TPR con N = 3 (comportamiento, unión).** `def_loo_j48.csv`: TPR por pliegue de 0,051 a 0,076, media **0,0603**, FP = 0 en los 8. El árbol es en los 8 pliegues una sola división, `orig_bytes <= 90` → BENIGN y `> 90` → DDoS (`results/def_loo/exploratorio/arboles_comportamiento_n3.csv`). Cruce con `data/zeek/def_k_n3_conn.log`: los 24.608 flujos de ataque con carga en el paquete 3 tienen `orig_bytes` > 90 con N = 3, y los 384.205 sin carga, ≤ 90; las 28 legítimas con carga se quedan en ≤ 90. Por tanto, **TPR 0,060 = 24.608 / 408.813 = 0,0602**: el árbol marca como ataque justo las conexiones cuya petición va en el paquete 3. No hubo que reentrenar.

**Corrección de la verificación de la memoria del mismo día:** el «6 %» de la memoria es correcto. Se había dado por incorrecto comparándolo con el 2,2 %, que mide otra cosa. La Tabla 13, que antes no se podía confirmar, queda confirmada.

SHA-256 (`results/caracterizacion/`): `conexiones_por_ejecucion.csv` `d631b08f508c603d430e180a0a954d635263643f4884a54dc1317bac8b174c8f`; `conn_state_por_clase.csv` `0952a16bea6aff534d86fdf968cb8676a4d44d57d292ed27430ebef80d6a28d6`; `estadisticos_flujo_completo.csv` `b8d9a4c0d187c798c73f185d9307904baeb381ea585f5b889297485ca1587bcf`; `http_metodo_ruta.csv` `3bbd0e82a0b13b13252b1aca833ade6d332ce501fc385142a386ed06aff393ee`; `loo_n3_comportamiento.csv` `f7609ad3cd59fd4b5ba006759c4476988adc60c7f492660267ac519b1c7e4569`; `n3_orig_bytes_mayor_90_por_ejecucion.csv` `0f976c36f99f56ce8fcc0f30504dcabdd2c211d9a87e318a520a375fef5d114d`; `paquete3_con_carga_ataque_por_ejecucion.csv` `93b564652ed147dff2ead352d8fa3170e1e361b7878d14725a25cc28626ce1a9`; `paquete3_frente_a_orig_bytes_n3.csv` `84b039d2cf3a10e732831795e5b5eb52afcf550a38ce243870e4f269971d12b9`; `paquete3_frente_a_paquete4.csv` `ca90d8d5fac38d987e82037670e309ee87c76c60a4d55dbe754392bb263df922`; `paquete3_por_clase.csv` `e7bb50f600bf7fb485877232129f6536f46945b2f9c0c7003b9b82f3b3f76966`; `paquete4_sentido_por_clase.csv` `c47a72ce818e9c4b7779b9fce491db77cb1cb97aad52047a51ee6552afaa8147`; `peticiones_por_conexion.csv` `c6c9375c449e80a2df4fabdbe693178fd112cda87e7031d8f26788d17aca09fb`; `user_agent_por_ejecucion.csv` `1c27b9dae61207be48ceb5f0c78f69168b8c80b9188a78608b82ef5285153521`.

## 2026-11-22 — PRERREGISTRO: contraste del etiquetado de CICIDS2017 con las etiquetas corregidas de Liu et al. [8], antes de ejecutarlo

Pedido por el tutor el 19/11 (capítulo 5). Criterios fijados antes de ejecutar el contraste. Antes de esta entrada solo se inspeccionó el CSV de [8] sin cruzar etiquetas: recuentos de `Label` por ventana, formato de la marca de tiempo y, en una muestra de 2 × 2.000 conexiones de los conn.log, el desfase de la marca y el sentido, sin leer etiquetas nuestras. En esa muestra el desfase fue exactamente 0 µs en 1.993 de 2.000 (`ddos_ventana`) y 1.949 de 2.000 (`benigno_1130_1330`), y el sentido salió invertido en 8 y 11.

**1. Datos.**
- Fichero: `data/externo/liu2022/friday.csv`, SHA-256 `ebd499e6f23bd59f9cb81bec28178491b02b925fa5640a24215c9437d79482d0`, 285.188.226 bytes, 547.557 filas y 91 columnas. No se versiona.
- Procedencia: extraído de `CICIDS2017_improved.zip`, descargado de Internet (`Zone.Identifier`, ZoneId = 3). El metadato no guarda la URL. El alumno indica el 22/11 que se descargó de https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/; no consta en los metadatos del fichero ni se ha comprobado. Fecha de descarga y versión: no registradas. El zip ya no está en `data/externo/`.
- Corresponde al conjunto corregido de [8] (Liu et al., CNS 2022, doi 10.1109/CNS56114.2022.9947235). Esto se infiere del nombre del zip y de la columna «Attempted Category»; no está comprobado con la página de descarga.
- Marca de tiempo `Timestamp`: cadena sin zona con 6 decimales; se lee como UTC (las filas DDoS caen en 18:56–19:16 UTC, la franja documentada por el CIC en hora local UTC−3).

**2. Conjunto.** Las 154.349 conexiones evaluadas: lista L de `_referencia` (`src/ml/prepare_weka.py`, con `PCAPS`, `data/labeled` y `RUTA_EXCLUSIONES`) sin EXCLUIDO, que ya incluye las 28 exclusiones adicionales (94.614 DDoS y 59.735 BENIGN). Aparte, las 3.018 conexiones EXCLUIDO (2.990 de `label_ddos` + 28 adicionales), solo para el cruce inverso. El script aborta si L no tiene 154.349 filas con ese reparto o si el SHA-256 del CSV no coincide.

**3. Emparejamiento.**
- Protocolo + 5-tupla en los dos sentidos; marcas en µs enteros (UTC): `ts` y `duration` de Zeek × 10⁶ redondeados (`duration` vacía = 0) y `Timestamp` de [8].
- Cada flujo de [8] se asigna a como mucho una conexión de Zeek (de las 157.367: L y EXCLUIDO): las candidatas son las de su protocolo y 5-tupla cuyo intervalo [ts − 1 ms, ts + duration + 1 ms] contiene el inicio del flujo; si hay varias, la más reciente con ts ≤ inicio + 1 ms.
- Flujo principal de una conexión: el flujo asignado que empieza a ≤ 1 ms de su `ts` (si hay más de uno, el más cercano; se cuenta cuántas veces pasa). El resto de flujos asignados son continuaciones.
- Sin pareja (a): conexión sin principal cuyo `ts` cae dentro de un flujo de [8] de su 5-tupla que empezó antes (inicio < ts − 1 ms ≤ ts ≤ inicio + `Flow Duration` + 1 ms). Sin pareja (b): sin principal y sin ese flujo.
- Sentido: «mismo» si `Src IP`/`Src Port` del principal son `id.orig_h`/`id.orig_p`; si no, «invertido».

**4. Acuerdo.**
- Acuerdo: nuestra DDoS con principal DDoS; nuestra BENIGN con principal BENIGN.
- Desacuerdo: cualquier otro cruce, desglosado por etiqueta de [8] (incluida «Botnet - Attempted»).
- Sin pareja (a) y (b): se informan aparte; no cuentan como acuerdo ni como desacuerdo.
- Porcentaje de acuerdo por clase = acuerdo / (acuerdo + desacuerdo) de esa clase.
- Conflicto de etiqueta: conexión con alguna continuación cuya etiqueta de [8] difiere de la de su principal.

**5. Cruce inverso.** Flujos de [8] que empiezan en las dos ventanas (UTC: `ddos_ventana` 18:50:00 ≤ t < 19:24:57; `benigno_1130_1330` 14:30:00 ≤ t < 16:30:00) y no se asignan a ninguna de las 154.349: por etiqueta de [8] y destino, que es «asignado a EXCLUIDO» con su motivo (`contiguo`, `red_atacante`, `bot_icmp`, `fragmentacion_ip`, `no_truncable`) o «sin conexión». Se da también el recuento de los asignados a L, para cuadrar el total.

**6. Uso del resultado.** El contraste no cambia nuestras etiquetas ni los resultados de CICIDS2017. Se informa como comprobación del etiquetado, posterior a esos resultados.

Script: `src/analysis/contraste_liu.py`; salida: `results/contraste_liu/`.

## 2026-11-22 — Resultados del contraste con Liu et al. [8] (prerregistrado en `8ede9a0`; solo hechos medidos)

`python -m src.analysis.contraste_liu` (SHA-256 del CSV de [8] comprobado; L = 154.349 = 94.614 DDoS + 59.735 BENIGN). Salida en `results/contraste_liu/`. Comprobación del etiquetado posterior a los resultados: no cambia etiquetas ni resultados.

| Nuestra etiqueta | Principal BENIGN | Principal DDoS | Sin pareja (a) | Sin pareja (b) | Acuerdo |
|---|---|---|---|---|---|
| DDoS (94.614) | 533 | 94.081 | 0 | 0 | 99,4367 % |
| BENIGN (59.735) | 58.103 | 0 | 1.473 | 159 | 100 % |

- Ningún principal con «Botnet», «Botnet - Attempted» ni «Portscan». Ninguna conexión con más de un flujo a ≤ 1 ms.
- Continuaciones: 1.652 conexiones BENIGN con 2.097 flujos; 0 DDoS; 0 conflictos de etiqueta. A conexiones sin pareja (a) se asignan además 124 flujos BENIGN.
- Desfase del principal: 0 µs en 58.103 BENIGN y 94.572 DDoS; 1 µs en 41 DDoS y entre 11 y 100 µs en 1 DDoS; mínimo −12 µs.
- Sentido invertido del principal: 533 DDoS y 213 BENIGN.
- Cruce inverso (flujos de [8] que empiezan en la ventana):
  - `ddos_ventana` (118.475): DDoS 94.081 a L y 1.063 a EXCLUIDO/`contiguo`; Botnet - Attempted 350 a EXCLUIDO/`red_atacante`; BENIGN 22.924 a L, 6 a `contiguo`, 5 a `fragmentacion_ip`, 2 a `red_atacante` y 44 sin conexión.
  - `benigno_1130_1330` (39.526): BENIGN 37.927 a L, 21 a `fragmentacion_ip` y 72 sin conexión; Botnet - Attempted 1.506 a `red_atacante`.
  - A conexiones `bot_icmp` y `no_truncable` no se asigna ningún flujo.

SHA-256: `src/analysis/contraste_liu.py` `4a43dac5259c71973cec9ea6e2ce54896cffb87c21df81d4ccbe9386c781fd65`; `acuerdo_por_clase.csv` `fd741b2913a5ef032ed5b09f4d02f4055ca2dab6b5f1452913809a7678d8a6dc`; `conflictos_detalle.csv` `65ae59ece7e2eed654784a7e326e54a73deb1a7b60d3afd6d2e0016b86789a85`; `continuaciones_por_clase.csv` `9ff4294f47777aee0fbb903c2329032b13df3d0b40ce04ae5facfc5c9a996f48`; `cruce_inverso.csv` `00e967482dc758b599cc4679676bac7c776ac9705da8ba5c90d00fed1ce0f2d1`; `desfase_cuantiles_us.csv` `1e6d41ffa77c86b11256aa9e49d1e427c7b690da9e52831cc08bd959a8419242`; `desfase_tramos_us.csv` `66227052d71aff512f9887fbb12cccf99b140c9cc6d343bbe9c8ffed5d0c8613`; `flujos_asignados_a_sin_pareja.csv` `ca4494d1eed7dc97b55566d6eecd0c17bf40ab86671ebe9deeb8eff797a9ef6e`; `principal_multiple.csv` `637d869175f480a2b23a243a8a27fbf79897c04120488d5b8172bfa34e9a4cf1`; `sentido_principal.csv` `15a55ee9b884870a70be20882010549dfb7e0ab11d27dfd878ed6933852bcdb2`; `tabla_etiquetas.csv` `2c85ceca92398b9e2fbe899a44f74c5de0d2d385410064aa04d8c6ccc37103a0`.

## 2026-11-22 — Procedencia del CSV de [8]: el zip descargado (complementa el prerregistro `8ede9a0`, que no se modifica)

`CICIDS2017_improved.zip` está en la carpeta de descargas del usuario (fuera del repositorio; no se versiona).
- Tamaño: 343.549.013 bytes. SHA-256 `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883`.
- Fecha del fichero (hora local del equipo): creado el 22/11/2026 a las 11:53:32; última escritura a las 11:54:03.
- `Zone.Identifier`: ZoneId = 3; `HostUrl` = https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip; `ReferrerUrl` = https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/.
- Contiene `friday.csv`, `monday.csv`, `thursday.csv`, `tuesday.csv` y `wednesday.csv`, con fecha interna del zip del 27/04/2023 (16:16–16:17). El `friday.csv` del zip, leído sin extraer, tiene 285.188.226 bytes y el mismo SHA-256 que `data/externo/liu2022/friday.csv` (`ebd499e6…2d0`).
- La versión del conjunto sigue sin registrar.

## 2026-11-22 — EXPLORATORIO POSTERIOR a los resultados del contraste con [8] (`e418ffa`): las 533 DDoS con principal BENIGN

Pedido por Dirección tras ver los resultados. No cambia etiquetas ni resultados. `python -m src.analysis.contraste_liu_exploratorio` rehace el emparejamiento prerregistrado con las funciones de `contraste_liu.py` (sin modificarlo). Los campos de Zeek salen del CSV etiquetado, que los copia del conn.log completo. Salida: `results/contraste_liu/exploratorio/`.

1. **Intersección:** las 533 DDoS con principal BENIGN son exactamente las 533 con sentido invertido; las 94.081 con principal DDoS tienen todas el mismo sentido.
2. **Las 533, en nuestro conn.log:**
   - `conn_state`: `RSTO` en las 533 (también en las 94.081).
   - `history`: `^hSADadfR` 491, `^hSADadftR` 20, `^hSDadfAR` 16, `^hSAaDdfR` 4, `^hSADafR` 2; las 533 empiezan por `^`. Entre las 94.081 en acuerdo, 640 empiezan por `^`.
   - `orig_bytes` 20 y `resp_bytes` 11.595 en las 533.
   - `orig_pkts`: 6 → 3, 7 → 139, 8 → 259, 9 → 108, 10 → 24.
3. **Las 533, en el principal de [8]:**
   - `Flow Duration`: mínimo 167.893 µs, p5 1.615.740, mediana 6.569.838, p95 12.354.473 y máximo 45.120.703.
   - `Total Fwd Packet`: 3 → 2, 4 → 99, 5 → 178, 6 → 206, 7 → 47, 8 → 1.
   - `Total Bwd packets`: 6 → 3, 7 → 139, 8 → 259, 9 → 108, 10 → 24.
   - Total de paquetes: 10 → 1, 11 → 48, 12 → 93, 13 → 139, 14 → 135, 15 → 86, 16 → 28, 17 → 3.
   - Como referencia, en las 94.081: `Flow Duration` con mediana 6.572.308 µs (mínimo 39.033, máximo 82.075.274); `Total Fwd Packet` de 6 a 14 (mediana 8) y `Total Bwd packets` de 3 a 13 (mediana 5).
4. **Por minuto (UTC, `ts` de Zeek), 533 / 94.081:**
   - 18:56 24 / 1.331; 18:57 63 / 4.867; 18:58 44 / 4.829; 18:59 34 / 4.819; 19:00 51 / 4.839.
   - 19:01 44 / 4.926; 19:02 38 / 4.873; 19:03 41 / 4.880; 19:04 24 / 4.807; 19:05 27 / 4.839.
   - 19:06 10 / 5.075; 19:07 17 / 4.907; 19:08 14 / 4.843; 19:09 20 / 4.862; 19:10 9 / 4.930.
   - 19:11 13 / 4.878; 19:12 10 / 4.937; 19:13 20 / 4.906; 19:14 18 / 4.885; 19:15 12 / 4.848.

SHA-256: `src/analysis/contraste_liu_exploratorio.py` `045fa3af5104a00ad71ad04c472be0c988e81fbaf6c5f4a45f06294c1475b57b`; `distribucion_conn_state.csv` `766996a5eef138f326268f1db2c569df38a6708a3118f23cbb17535318b6ba1e`; `distribucion_history.csv` `35d28ad2de12b368e986a557396f36fe7064f9afde4955770ffc372a7228243b`; `estadisticos_numericos.csv` `509f0b11447333af9d0a3de262fd7f4edcf503eebff5228c0e6e42018813e7ed`; `interseccion_desacuerdo_sentido.csv` `dffe405a575a5789e776f313fa8cb8a83172fe75942ca0675ce942636b67bc49`; `por_minuto.csv` `ad08a19d0d0c15843ed269d255b7e581f588d99ce985fa35c81c17b1cef1d245`; `valores_533_bwd_liu.csv` `10894e69dd355870325487ae68cc7bdae0826f84a62f51be49b33e32cdb40699`; `valores_533_fwd_liu.csv` `59103274fa4b5cc3913292e6fecb3a682c9549ac2d59a6d587fc60b2e215db93`; `valores_533_orig_bytes.csv` `4798721f4b9cb9ed8819a8db25ccdf0434efa5216d147290f9562fb9011a79ad`; `valores_533_orig_pkts.csv` `4ef6150c28ffa70e0d3d115d67b687a5edd456bfccb071ee023ed149f38ae574`; `valores_533_pkts_liu.csv` `e811732847fd2155da748d591771ed43a0a288a6f2525f79cdf6e522bb400150`; `valores_533_resp_bytes.csv` `d1697083c7a94d7db229113267ad82a049a2cbc4a75c2650baafb0a8bd6c70bb`.

## 2026-11-22 — COMPROBACIÓN POSTERIOR: recálculo de la Tabla 16 de la memoria (conexiones por clase de los pilotos v4–v9)

Pedido por Dirección (22/11). Comprobación posterior a los resultados: no cambia ninguna decisión ni resultado. Script `src/analysis/conexiones_pilotos.py` (commit `50e2998`): `label_fase2` (etiquetado por papel de nodo) sobre el conn.log completo de cada piloto (`conn_log_ref` de `EJECUCIONES`, `prueba_fase1/zeek_piloto_vK/conn.log`); `sin_datos` y `otro` quedan fuera de ataque / legítimo, como en def_1–def_8. Salida: `results/caracterizacion/conexiones_pilotos_v4_v9.csv`, SHA-256 `2a52068abdc2c29a889c14bece9ac30be27e120223376d703e63daae02502e94`.

| Piloto | Atacante | Total | Ataque | Legítimo | sin_datos | otro | Tabla 16 |
|---|---|---|---|---|---|---|---|
| v4 | 10.0.2.10 | 54.345 | 52.052 | 2.291 | 0 | 2 | coincide |
| v5 | 10.0.1.10 | 47.512 | 45.244 | 2.261 | 4 | 3 | coincide |
| v6 | 10.0.2.10 | 55.485 | 53.265 | 2.218 | 0 | 2 | coincide |
| v7 | 10.0.1.10 | 52.209 | 50.070 | 2.121 | 16 | 2 | coincide |
| v8 | 10.0.2.10 | 53.757 | 51.515 | 2.232 | 8 | 2 | coincide |
| v9 | 10.0.1.10 | 51.868 | 49.546 | 2.322 | 0 | 0 | coincide |

## 2026-11-29 — Corrección posterior: viabilidad de la serie 2a

Corrige las cifras de las entradas del 20/11 (l.2099 y l.2300), que no se modifican. Medido el 29/11 sobre `prueba_fase1/viab_2a_edge_20-11.pcap` (SHA-256 `75c2026049ef2a2c9ffb150d485570be5a41c291af94f680aa5d9645e7042837`) con tshark y capinfos 3.6.2 en WSL.

- **Duración.** tcpdump duró 150 s (`viab2a.sh`), pero Edge solo generó tráfico unos 120 s: 46 SYN de 10.0.1.10 al puerto 80 entre los segundos 0,0 y 118,0 de la captura (`tcp.flags.syn==1 && tcp.flags.ack==0`). Última petición HTTP en el segundo 118,3; paquetes de 10:43:57,93 a 10:46:02,81 UTC (124,9 s).
- **Estimación.** Las líneas 2099 y 2300 dividen por 150 s (46 × 720 / 150 ≈ 220). La estimación correcta es de menos de 300 conexiones en 12 minutos (46 × 720 / 118 ≈ 281), no ~220.
- **Decisión.** No cambia: la serie 2a sigue sin hacerse, porque el mínimo es de 1.000 conexiones legítimas por ejecución (decisión del 07/11).
- **Script.** No consta qué script generó la captura: `ataque2a_edge_viab.ps1 -FreshProfile` o `ataque2a_edge.ps1 -Segundos 120` producen el mismo tráfico. La ausencia de respuestas 304 y de peticiones condicionales (`If-None-Match`, `If-Modified-Since`), con `style.css` pedido en cada carga de página (17 veces), confirma un perfil nuevo en cada lanzamiento.
