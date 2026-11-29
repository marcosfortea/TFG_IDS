#!/bin/sh
# Viabilidad 2a (desechable): captura corta en eth4 y cuenta SYN de cliente.
# No fija semilla ni escribe captura_<serie>: no interfiere con las ejecuciones reales.
#   sh viab2a.sh start            -> tcpdump 150 s en eth4 (/viab.pcap). Lanza Edge 120 s en W1 ahora.
#   sh viab2a.sh count 10.0.1.10  -> SYN de ese cliente al puerto 80 y estimacion a 12 min
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
case "$1" in
  start)
    docker exec $R pkill -9 tcpdump 2>/dev/null
    docker exec -d $R timeout 150 tcpdump -i eth4 -w /viab.pcap
    sleep 2
    docker exec $R ls -l /viab.pcap >/dev/null 2>&1 || { echo "ERROR: no arranco tcpdump"; exit 1; }
    echo "Captura de 150 s en marcha. Lanza Edge 120 s en W1 AHORA."
    ;;
  count)
    IP=$2
    [ -z "$IP" ] && { echo "uso: sh viab2a.sh count <IP>"; exit 1; }
    N=$(docker exec $R tcpdump -nr /viab.pcap "src host $IP and dst port 80 and tcp[tcpflags]==2" 2>/dev/null | wc -l)
    echo "SYN de $IP en 150 s: $N   ->   estimado a 12 min: $((N * 720 / 150))"
    ;;
  *) echo "uso: sh viab2a.sh start | count <IP>";;
esac
