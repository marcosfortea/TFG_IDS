from src.flow.flow import Flow


class FlowManager:
    def __init__(self):
        self.flows = {}

    def process_packet(
        self,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        packet_size
    ):

        if protocol not in ["TCP", "UDP"]:
            raise ValueError(f"Protocolo no soportado: {protocol}")

        if packet_size < 0:
            raise ValueError("El tamaño del paquete no puede ser negativo")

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
            flow.add_packet(packet_size, "forward")

        # Paquete en la dirección inversa
        elif reverse_key in self.flows:

            flow = self.flows[reverse_key]
            flow.add_packet(packet_size, "backward")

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

            flow.add_packet(packet_size, "forward")