import os
import sys
from scapy.all import *
print("**** Network Packet Monitor Analyzer ****")
print("This program is provided for authorized educational and testing use only.")
accept_terms = input("\nDo you agree to these terms? (y/n): ")

if accept_terms.lower() != 'y':
    print("Program terminated — terms not accepted.")
    sys.exit()

print("\nCapturing Started ")

def packet_sniff(packet):
    if packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol = packet[IP].proto
        payload = str(packet[TCP].payload)

        log_entry = f"\nSource: {src_ip}:{src_port}\n"
        log_entry += f"Destination: {dst_ip}:{dst_port}\n"
        log_entry += f"Protocol: {protocol}\n"
        log_entry += f"Data Preview: {payload[:50]}...\n"

        print(log_entry, end='')
        with open('packet_capture_log.txt', 'a') as f:
            f.write(log_entry)

output_file = "packet_capture_log.txt"

sniff(filter="tcp", prn=packet_sniff, store=0, count=10)

print(f"\n Capture complete. Results saved in: {output_file}")
