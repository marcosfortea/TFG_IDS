import time


class Flow:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):

        self.src_ip = src_ip
        self.dst_ip = dst_ip

        self.src_port = src_port
        self.dst_port = dst_port

        self.protocol = protocol

        # Se fijan con el timestamp del primer/último paquete, no con el reloj
        # del sistema, para que duration() sea correcta al leer un pcap.
        self.start_time = None
        self.end_time = None

        # Estadísticas generales
        self.packet_count = 0
        self.total_bytes = 0

        # Estadísticas por dirección
        self.spkts = 0
        self.dpkts = 0

        self.sbytes = 0
        self.dbytes = 0

        # TTL del primer paquete de cada dirección (no la media: en
        # UNSW-NB15 es prácticamente constante dentro de un mismo flujo).
        # None mientras esa dirección no ha visto ningún paquete.
        self.sttl = None
        self.dttl = None

    def add_packet(self, packet_size, direction, timestamp=None, ttl=None):

        if timestamp is None:
            timestamp = time.time()

        if self.start_time is None:
            self.start_time = timestamp

        self.packet_count += 1
        self.total_bytes += packet_size

        if direction == "forward":
            self.spkts += 1
            self.sbytes += packet_size
            if self.sttl is None:
                self.sttl = ttl

        elif direction == "backward":
            self.dpkts += 1
            self.dbytes += packet_size
            if self.dttl is None:
                self.dttl = ttl

        self.end_time = timestamp

    def duration(self):

        if self.end_time is None:
            return 0

        return self.end_time - self.start_time