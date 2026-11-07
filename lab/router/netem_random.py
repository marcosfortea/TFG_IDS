import random, subprocess, time, sys, datetime

seed = int(sys.argv[1]) if len(sys.argv) > 1 else 42
rng = random.Random(seed)
interfaces = ["eth0", "eth1"]

while True:
    for iface in interfaces:
        delay = rng.randint(10, 100)
        subprocess.run(["tc", "qdisc", "replace", "dev", iface, "root", "netem", "delay", f"{delay}ms"])
        print(f"{datetime.datetime.utcnow().isoformat()} {iface} delay={delay}ms seed={seed}", flush=True)
    time.sleep(15)
