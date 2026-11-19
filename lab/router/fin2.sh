#!/bin/sh
# Variante de fin.sh para las series 2a y 2b (captura_<serie>_<N>.pcap, netem_log_<serie>_<N>.txt).
# uso: sh fin2.sh <2a|2b> <N 1-4>
S=$1
N=$2
case $S in
  2a|2b) ;;
  *) echo "ERROR: uso: sh fin2.sh <2a|2b> <N 1-4>"; exit 1;;
esac
case $N in
  1|4) A=10.0.1.10; L=10.0.2.10;;
  2|3) A=10.0.2.10; L=10.0.1.10;;
  *) echo "ERROR: uso: sh fin2.sh <2a|2b> <N 1-4>"; exit 1;;
esac
D=/mnt/hgfs/compartida
F=/captura_${S}_${N}.pcap
NL=/netem_log_${S}_${N}.txt
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
if docker exec $R ps | grep -q "tcpdump -i eth4"; then echo "ERROR: la captura sigue en marcha"; exit 1; fi
docker exec $R ls -l $F || { echo "ERROR: no hay pcap"; exit 1; }
docker cp $R:$F $D/captura_${S}_${N}.pcap || { echo "ERROR: cp pcap"; exit 1; }
docker cp $R:$NL $D/netem_log_${S}_${N}.txt || { echo "ERROR: cp log"; exit 1; }
docker exec $R pkill -9 -f netem_random.py
ls -l $D/captura_${S}_${N}.pcap $D/netem_log_${S}_${N}.txt
echo "Primer paquete (UTC):"
docker exec $R tcpdump -nr $F -tttt -c 1 2>/dev/null | cut -c1-26
for IP in $A $L; do
  echo "SYN desde $IP (n, primero, ultimo):"
  docker exec $R tcpdump -nr $F -tttt "src host $IP and dst port 80 and tcp[tcpflags]==2" 2>/dev/null | awk 'NR==1{p=$2}{u=$2}END{print NR, p, u}'
done
echo "Atacante = $A. Su primer SYN debe caer ~2:00 tras el primer paquete y el ultimo ~10:00. OK"
