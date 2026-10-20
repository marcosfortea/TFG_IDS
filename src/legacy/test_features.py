import time

from src.legacy.flow.flow import Flow
from src.legacy.features.feature_extractor import FeatureExtractor


flow = Flow(
    "192.168.1.10",
    "8.8.8.8",
    50000,
    443,
    "TCP"
)

flow.add_packet(100, "forward")
time.sleep(1)
flow.add_packet(300, "forward")
time.sleep(1)
flow.add_packet(500, "forward")

features = FeatureExtractor.extract(flow)

print(features)