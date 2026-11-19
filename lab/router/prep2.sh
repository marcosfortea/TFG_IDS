#!/bin/sh
# Variante de prep.sh para las series 2a y 2b (prep.sh solo vale para LOIC + legit_mix.ps1).
# uso: sh prep2.sh <2a|2b>
#   2a: legitimo = bucle de Edge (ataque2a_edge.ps1); el atacante es LOIC manual, no hay nada que copiar
#   2b: atacante = inundacion de curl (ataque2b_curl.ps1) y legitimo = legit_mix.ps1: se comprueban los dos
# Los .ps1 se copian al router (/) y los sirve http.server:8000, como legit_mix.ps1 en prep.sh.
S=$1
D=/mnt/hgfs/compartida
case $S in
  2a) GENS="ataque2a_edge.ps1";;
  2b) GENS="ataque2b_curl.ps1 legit_mix.ps1";;
  *) echo "ERROR: uso: sh prep2.sh <2a|2b>"; exit 1;;
esac
R=$(docker ps -q --filter ancestor=lab-router:1)
[ -z "$R" ] && { echo "ERROR: nodos no arrancados"; exit 1; }
docker cp $D/netem_random.py $R:/netem_random.py || { echo "ERROR: cp netem"; exit 1; }
for G in $GENS; do
  docker cp $D/$G $R:/$G || { echo "ERROR: cp $G"; exit 1; }
done
docker exec $R ps | grep -q "http.server" || docker exec -d $R python3 -m http.server 8000
S15=$(docker exec $R grep -c "time.sleep(15)" /netem_random.py)
echo "serie $S"
echo "netem sleep(15): $S15"
[ "$S15" -ge 1 ] || { echo "ERROR: netem no es la version de 15 s"; exit 1; }
for G in $GENS; do
  L1=$(docker exec $R head -n 1 /$G)
  IPS=$(docker exec $R grep -c "10.0.100.10" /$G)
  NET=$(docker exec $R grep -ciE "netem|tc qdisc" /$G)
  echo "$G linea 1: $L1 | menciones del servidor 10.0.100.10: $IPS | menciones de netem: $NET"
  [ -n "$L1" ] || { echo "ERROR: $G vacio"; exit 1; }
  [ "$IPS" -ge 1 ] || { echo "ERROR: $G no apunta a 10.0.100.10"; exit 1; }
  [ "$NET" = "0" ] || { echo "ERROR: $G contiene codigo de netem (script equivocado)"; exit 1; }
  if [ "$G" = "legit_mix.ps1" ]; then
    case "$L1" in
      '$base'*) ;;
      *) echo "ERROR: legit_mix.ps1 incorrecto"; exit 1;;
    esac
  fi
done
echo OK
