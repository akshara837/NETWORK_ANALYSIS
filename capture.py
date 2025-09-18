from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list
import pandas as pd

# --- User Settings ---
num_packets = 200  # total packets to capture

# Get a list of all available network interfaces
iface_list = get_if_list()

# List to store packet info
packet_list = []

# Function to process each packet
def process_packet(pkt):
    """
    Processes a single packet to extract relevant information
    and appends it to a global list.
    """
    if IP in pkt:
        # Determine protocol and ports
        proto = "Other"
        src_port = ""
        dst_port = ""
        flags = ""
        
        if TCP in pkt:
            proto = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = pkt[TCP].flags
        elif UDP in pkt:
            proto = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"
            # ICMP does not use ports, so these are left empty
            pass

        # Check for HTTP info if it's a TCP packet on port 80
        http_info = ""
        if proto == "TCP" and (pkt[TCP].sport == 80 or pkt[TCP].dport == 80):
            if Raw in pkt:
                # Decode payload and get HTTP headers
                try:
                    payload = pkt[Raw].load.decode(errors='ignore')
                    lines = payload.split("\r\n")
                    http_info = "; ".join([line for line in lines[:5] if line])
                except Exception:
                    # In case of decoding errors
                    pass

        # Append packet info to the list
        packet_list.append({
            "Time": pkt.time,
            "Source_IP": pkt[IP].src,
            "Destination_IP": pkt[IP].dst,
            "Protocol": proto,
            "Source_Port": src_port,
            "Destination_Port": dst_port,
            "Length": len(pkt),
            "Flags": flags,
            "HTTP_Info": http_info
        })

# --- Capture packets ---
print(f"Capturing {num_packets} packets on interfaces: {', '.join(iface_list)}...")
# Note: This requires root/administrator privileges to run.
sniff(prn=process_packet,
      count=num_packets,
      iface=iface_list)
        
# --- Export CSV ---
df = pd.DataFrame(packet_list)
csv_file = "captured_packets.csv"
df.to_csv(csv_file, index=False)
print(f"CSV exported successfully as {csv_file}!")
print("Make sure to upload this file to the Streamlit app for analysis.")
