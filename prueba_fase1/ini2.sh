#!/bin/sh
# Variante de ini.sh para las series 2a y 2b. No toca las definitivas de LOIC: otras semillas y otros nombres.
# uso: sh ini2.sh <2a|2b> <N 1-4>
#   2a: semilla 4000+N, atacante LOIC (manual), legitimo = bucle de Edge (ataque2a_edge.ps1)
#   2b: semilla 5000+N, atacante = inundacion de curl (ataque2b_curl.ps1), legitimo = legit_mix.ps1
#   atacante por N: 1->W1, 2->W2, 3->W2, 4->W1 (igual que ini.sh)
S=$1
N=$2
case $S in
  2a) BASE=4000; AK=LOIC; ATK="LOIC"; GEN="bucle de Edge (ataque2a_edge.ps1)";;
  2b) BASE=5000; AK=curl; ATK="inundacion curl (ataque2b_curl.ps1)"; GEN="legit_mix.ps1";;
  *) echo "ERROR: uso: sh ini2.sh <2a|2b> <N 1-4>"; exit 1;;
esac
case $N in
  1|4) AT=W1; LE=W2;;
  2|3) AT=W2; LE=W1;;
  *) echo "ERROR: uso: sh ini2.sh <2a|2b> <N 1-4>"; exit 1;;
esac
SEED=$((BASE+N))
P=/captura_${S}_${N}.pcap
NL=/netem_log_${S}_${N}.txt
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
echo "${S}_$N: atacante $AT ($ATK), legitimo $LE ($GEN), semilla $SEED"
docker exec $R pkill -9 -f netem_random.py
docker exec $R pkill -9 tcpdump
sleep 1
docker exec -d $R sh -c "python3 /netem_random.py $SEED > $NL 2>&1"
T=$(date -u +%s)
docker exec -d $R timeout 720 tcpdump -i eth4 -w $P
sleep 3
docker exec $R ls -l $P || { echo "ERROR: no hay pcap"; exit 1; }
NN=$(docker exec $R ps | grep -cE "[0-9] python3 /netem_random.py")
NT=$(docker exec $R ps | grep -c "tcpdump -i eth4")
echo "procesos netem: $NN (debe ser 1); tcpdump: $NT (debe ser 2)"
[ "$NN" = "1" ] && [ "$NT" -ge 1 ] || { echo "ERROR: procesos incorrectos"; exit 1; }
echo "Hora UTC de la GNS3 VM (las Windows van con otro reloj):"
echo "  inicio captura: $(date -u -d @$T +%T)"
echo "  $AK start:     $(date -u -d @$((T+120)) +%T)"
echo "  $AK stop:      $(date -u -d @$((T+600)) +%T)"
echo "  fin captura:    $(date -u -d @$((T+720)) +%T)"
echo "AHORA: lanza el generador legitimo ($GEN) en $LE. OK"
