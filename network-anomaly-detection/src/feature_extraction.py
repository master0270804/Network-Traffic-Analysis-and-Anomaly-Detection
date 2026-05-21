from scapy.all import rdpcap
import pandas as pd

packets = rdpcap("pcap_files/sample_traffic.pcapng")

data = []

for pkt in packets:

    if pkt.haslayer("IP"):

        src = pkt["IP"].src
        dst = pkt["IP"].dst
        proto = pkt["IP"].proto
        length = len(pkt)

        data.append([src, dst, proto, length])

df = pd.DataFrame(data, columns=[
    "Source_IP",
    "Destination_IP",
    "Protocol",
    "Packet_Length"
])

print(df.head())