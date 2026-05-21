from scapy.all import rdpcap

packets = rdpcap("pcap_files/sample_traffic.pcapng")

print("Total Packets Captured:", len(packets))

for packet in packets[:5]:
    print(packet.summary())