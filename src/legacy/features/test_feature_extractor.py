from src.legacy.flow.flow import Flow
from src.legacy.features.feature_extractor import FeatureExtractor


flow = Flow(
    "192.168.1.10",
    "8.8.8.8",
    50000,
    443,
    "TCP"
)


# Dos paquetes enviados
flow.add_packet(100, "forward")
flow.add_packet(200, "forward")

# Un paquete recibido
flow.add_packet(300, "backward")


features = FeatureExtractor.extract(flow)

print(features)