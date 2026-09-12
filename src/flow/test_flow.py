from flow.flow import Flow


flow = Flow(
    "192.168.1.41",
    "85.208.10.203",
    50000,
    443,
    "TCP"
)


flow.add_packet(1000)
flow.add_packet(2000)


print(flow.packet_count)
print(flow.total_bytes)