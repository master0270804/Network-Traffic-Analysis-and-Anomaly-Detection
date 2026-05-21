from scapy.all import sniff
import pandas as pd

from sklearn.preprocessing import LabelEncoder
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest

# Store packet data
data = []

# Function to process packets
def process_packet(pkt):

    if pkt.haslayer("IP"):

        src = pkt["IP"].src
        dst = pkt["IP"].dst
        proto = pkt["IP"].proto
        length = len(pkt)

        data.append([src, dst, proto, length])

        print(f"Packet Captured: {src} -> {dst}")

# Capture live packets
print("Capturing packets...")

sniff(prn=process_packet, count=20)

# Create DataFrame
df = pd.DataFrame(data, columns=[
    "Source_IP",
    "Destination_IP",
    "Protocol",
    "Packet_Length"
])

# Encode text data
encoder = LabelEncoder()

df["Source_IP"] = encoder.fit_transform(df["Source_IP"])
df["Destination_IP"] = encoder.fit_transform(df["Destination_IP"])

# Scale data
scaler = StandardScaler()

scaled_data = scaler.fit_transform(df)

# Train model
model = IsolationForest(contamination=0.1)

model.fit(scaled_data)

# Predict anomalies
df["Anomaly"] = model.predict(scaled_data)

print("\nDetection Results:\n")

print(df)

df.to_csv("reports/results.csv",index=False)
print("Results saved")