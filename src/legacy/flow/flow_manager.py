import time

from src.legacy.flow.flow import Flow

# Mismo valor de inactividad usado por CICFlowMeter y Argus para cerrar un
# flujo: defendible y comparable con esas herramientas en la memoria.
DEFAULT_TIMEOUT_SECONDS = 120

# Barrer los flujos inactivos cada N paquetes en vez de en cada paquete: con
# pcaps de ~1 GB y cientos de miles de flujos concurrentes, un barrido O(n)
# por paquete haría el procesado inviable. N paquetes de margen antes de
# expirar no afecta a la corrección: close_all_flows() recoge al final
# cualquier flujo que quedara sin barrer.
DEFAULT_SWEEP_INTERVAL = 1000


class FlowManager:
    def __init__(self, timeout_seconds=DEFAULT_TIMEOUT_SECONDS, sweep_interval=DEFAULT_SWEEP_INTERVAL):
        self.flows = {}
        self.closed_flows = []
        self.timeout_seconds = timeout_seconds
        self.sweep_interval = sweep_interval
        self._packets_since_sweep = 0

    def process_packet(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        packet_size,
        timestamp=None,
        ttl=None
    ):

        if timestamp is None:
            timestamp = time.time()

        if protocol not in ["TCP", "UDP"]:
            raise ValueError(f"Protocolo no soportado: {protocol}")

        if packet_size < 0:
            raise ValueError("El tamaño del paquete no puede ser negativo")

        self._packets_since_sweep += 1
        if self._packets_since_sweep >= self.sweep_interval:
            self._expire_inactive_flows(timestamp)
            self._packets_since_sweep = 0

        key = (
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol
        )

        reverse_key = (
            dst_ip,
            src_ip,
            dst_port,
            src_port,
            protocol
        )

        # Paquete en la dirección original
        if key in self.flows:

            flow = self.flows[key]
            flow.add_packet(packet_size, "forward", timestamp, ttl)

        # Paquete en la dirección inversa
        elif reverse_key in self.flows:

            flow = self.flows[reverse_key]
            flow.add_packet(packet_size, "backward", timestamp, ttl)

        # Flujo nuevo
        else:

            flow = Flow(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol
            )

            self.flows[key] = flow

            flow.add_packet(packet_size, "forward", timestamp, ttl)

    def _expire_inactive_flows(self, current_timestamp):
        expired_keys = [
            key for key, flow in self.flows.items()
            if current_timestamp - flow.end_time > self.timeout_seconds
        ]
        for key in expired_keys:
            self.closed_flows.append(self.flows.pop(key))

    def close_all_flows(self):
        """Cierra y devuelve todos los flujos: los ya expirados por timeout
        más los que sigan abiertos (p.ej. al terminar de leer un pcap)."""
        flows = self.closed_flows + list(self.flows.values())
        self.flows.clear()
        self.closed_flows = []
        return flows
