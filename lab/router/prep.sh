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