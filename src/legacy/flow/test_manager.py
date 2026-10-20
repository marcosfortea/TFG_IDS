from src.legacy.flow.flow_manager import FlowManager

manager = FlowManager()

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

flow = list(manager.flows.values())[0]

print(flow.packet_count)
print(flow.total_bytes)