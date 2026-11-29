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