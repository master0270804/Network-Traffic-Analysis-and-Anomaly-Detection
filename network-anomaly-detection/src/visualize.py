from scapy.all import rdpcap
import pandas as pd

from sklearn.preprocessing import LabelEncoder
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest

import matplotlib.pyplot as plt

# Read packets
packets = rdpcap("pcap_files/sample_traffic.pcapng")

# Extract features
data = []

for pkt in packets:

    if pkt.haslayer("IP"):

        src = pkt["IP"].src
        dst = pkt["IP"].dst
        proto = pkt["IP"].proto
        length = len(pkt)

        data.append([src, dst, proto, length])

# Create DataFrame
df = pd.DataFrame(data, columns=[
    "Source_IP",
    "Destination_IP",
    "Protocol",
    "Packet_Length"
])

# Encode IP addresses
encoder = LabelEncoder()

df["Source_IP"] = encoder.fit_transform(df["Source_IP"])
df["Destination_IP"] = encoder.fit_transform(df["Destination_IP"])

# Scale data
scaler = StandardScaler()

scaled_data = scaler.fit_transform(df)

# Isolation Forest model
model = IsolationForest(contamination=0.1)

model.fit(scaled_data)

# Predict anomalies
df["Anomaly"] = model.predict(scaled_data)

# Plot graph
plt.figure(figsize=(10,5))

plt.scatter(
    df.index,
    df["Packet_Length"],
    c=df["Anomaly"]
)

plt.xlabel("Packet Number")
plt.ylabel("Packet Length")
plt.title("Network Traffic Anomaly Detection")

plt.show()