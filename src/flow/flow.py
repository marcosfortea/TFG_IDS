import time


class Flow:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):

        self.src_ip = src_ip
        self.dst_ip = dst_ip

        self.src_port = src_port
        self.dst_port = dst_port

        self.protocol = protocol

        self.start_time = time.time()
        self.end_time = None

        # Estadísticas generales
        self.packet_count = 0
        self.total_bytes = 0

        # Estadísticas por dirección
        self.spkts = 0
        self.dpkts = 0

        self.sbytes = 0
        self.dbytes = 0

    def add_packet(self, packet_size, direction):

        self.packet_count += 1
        self.total_bytes += packet_size

        if direction == "forward":
            self.spkts += 1
            self.sbytes += packet_size

        elif direction == "backward":
            self.dpkts += 1
            self.dbytes += packet_size

        self.end_time = time.time()

    def duration(self):

        if self.end_time is None:
            return 0

        return self.end_time - self.start_time