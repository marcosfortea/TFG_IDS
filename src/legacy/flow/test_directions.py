from src.legacy.flow.flow_manager import FlowManager


manager = FlowManager()


# PC → servidor
manager.process_packet(
    "192.168.1.10",
    "8.8.8.8",
    50000,
    443,
    "TCP",
    100
)

manager.process_packet(
    "192.168.1.10",
    "8.8.8.8",
    50000,
    443,
    "TCP",
    200
)


# Servidor → PC
manager.process_packet(
    "8.8.8.8",
    "192.168.1.10",
    443,
    50000,
    "TCP",
    300
)


flow = manager.flows[
    (
        "192.168.1.10",
        "8.8.8.8",
        50000,
        443,
        "TCP"
    )
]


print("Paquetes origen:", flow.spkts)
print("Paquetes destino:", flow.dpkts)

print("Bytes origen:", flow.sbytes)
print("Bytes destino:", flow.dbytes)