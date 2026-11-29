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