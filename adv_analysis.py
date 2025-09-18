# save this file as enhanced_app.py
import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from datetime import datetime, timedelta
import random

st.set_page_config(page_title="Network Anomaly Detection Dashboard", layout="wide")

# ==============================
# Helper Functions for Anomaly Detection
# ==============================

def detect_statistical_anomalies(data, threshold_multiplier=3):
    """Detect anomalies using statistical methods (mean + std)"""
    mean_val = data.mean()
    std_val = data.std()
    threshold = mean_val + threshold_multiplier * std_val
    return data > threshold

def detect_iqr_anomalies(data):
    """Detect anomalies using Interquartile Range (IQR)"""
    Q1 = data.quantile(0.25)
    Q3 = data.quantile(0.75)
    IQR = Q3 - Q1
    lower_bound = Q1 - 1.5 * IQR
    upper_bound = Q3 + 1.5 * IQR
    return (data < lower_bound) | (data > upper_bound)

def detect_volume_anomalies(df, window_size='1min'):
    """Detect traffic volume anomalies"""
    traffic_volume = df.groupby(pd.Grouper(key='Time', freq=window_size)).size()
    anomalies = detect_statistical_anomalies(traffic_volume, 2.5)
    return traffic_volume, anomalies

def detect_port_scanning(df, time_window='30s', unique_ports_threshold=10):
    """Detect potential port scanning activities"""
    port_scans = []
    grouped = df.groupby(['Source_IP', pd.Grouper(key='Time', freq=time_window)])
    for (src_ip, time_bin), group in grouped:
        if 'Destination_Port' in df.columns:
            unique_dst_ports = group['Destination_Port'].nunique()
            unique_dst_ips = group['Destination_IP'].nunique()
            if unique_dst_ports >= unique_ports_threshold:
                port_scans.append({
                    'Source_IP': src_ip,
                    'Time': time_bin,
                    'Unique_Ports': unique_dst_ports,
                    'Unique_Destinations': unique_dst_ips,
                    'Packet_Count': len(group)
                })
    return pd.DataFrame(port_scans)

def detect_dos_attacks(df, time_window='10s', packet_threshold=100):
    """Detect potential DoS attacks"""
    dos_attacks = []
    grouped = df.groupby(['Destination_IP', pd.Grouper(key='Time', freq=time_window)])
    for (dst_ip, time_bin), group in grouped:
        packet_count = len(group)
        unique_sources = group['Source_IP'].nunique()
        if packet_count >= packet_threshold:
            dos_attacks.append({
                'Destination_IP': dst_ip,
                'Time': time_bin,
                'Packet_Count': packet_count,
                'Unique_Sources': unique_sources,
                'Attack_Type': 'DoS' if unique_sources < 5 else 'DDoS'
            })
    return pd.DataFrame(dos_attacks)

def detect_suspicious_ips(df, time_window='10s', packet_threshold=100, unique_ports_threshold=10, unique_dest_threshold=20):
    """Detect suspicious activities by focusing on internal anomalies."""
    suspicious_ips = []
    if df.empty or 'Source_IP' not in df.columns:
        return pd.DataFrame(suspicious_ips)

    # Assume the most frequent source IP is the "main IP"
    main_ip = df['Source_IP'].mode()[0]
    internal_df = df[df['Source_IP'] == main_ip]

    # Use IQR for anomaly detection on unique destinations
    if 'Destination_IP' in internal_df.columns:
        unique_dest_counts = internal_df.groupby(pd.Grouper(key='Time', freq=time_window))['Destination_IP'].nunique().reset_index(name='unique_dest_count')
        Q1, Q3 = unique_dest_counts['unique_dest_count'].quantile(0.25), unique_dest_counts['unique_dest_count'].quantile(0.75)
        IQR = Q3 - Q1
        upper_bound = Q3 + 1.5 * IQR
        unusual_connections = unique_dest_counts[unique_dest_counts['unique_dest_count'] > upper_bound]
        for _, row in unusual_connections.iterrows():
            suspicious_ips.append({
                'IP Address': main_ip,
                'Suspicion Reason': 'Too many unique destinations',
                'Count': int(row['unique_dest_count']),
                'Time': row['Time']
            })

    # Use IQR for anomaly detection on unique ports
    if 'Destination_Port' in internal_df.columns:
        unique_ports_counts = internal_df.groupby(pd.Grouper(key='Time', freq=time_window))['Destination_Port'].nunique().reset_index(name='unique_port_count')
        Q1p, Q3p = unique_ports_counts['unique_port_count'].quantile(0.25), unique_ports_counts['unique_port_count'].quantile(0.75)
        IQRp = Q3p - Q1p
        upper_bound_port = Q3p + 1.5 * IQRp
        unusual_ports = unique_ports_counts[unique_ports_counts['unique_port_count'] > upper_bound_port]
        for _, row in unusual_ports.iterrows():
            suspicious_ips.append({
                'IP Address': main_ip,
                'Suspicion Reason': 'Unusual number of unique ports',
                'Count': int(row['unique_port_count']),
                'Time': row['Time']
            })

    # Use IQR for anomaly detection on high upload volume
    if 'Length' in internal_df.columns and 'Destination_Port' in internal_df.columns:
        uploaded_bytes = internal_df[internal_df['Destination_Port'] != 80].groupby(pd.Grouper(key='Time', freq=time_window))['Length'].sum().reset_index(name='uploaded_bytes')
        Q1b, Q3b = uploaded_bytes['uploaded_bytes'].quantile(0.25), uploaded_bytes['uploaded_bytes'].quantile(0.75)
        IQRb = Q3b - Q1b
        upper_bound_bytes = Q3b + 1.5 * IQRb
        high_uploads = uploaded_bytes[uploaded_bytes['uploaded_bytes'] > upper_bound_bytes]
        for _, row in high_uploads.iterrows():
            suspicious_ips.append({
                'IP Address': main_ip,
                'Suspicion Reason': 'High data upload volume',
                'Bytes': int(row['uploaded_bytes']),
                'Time': row['Time']
            })

    return pd.DataFrame(suspicious_ips).drop_duplicates(subset=['IP Address', 'Suspicion Reason'])

def calculate_bandwidth_utilization(df, time_window='1min'):
    """Calculate bandwidth utilization over time"""
    if 'Length' in df.columns:
        bandwidth = df.groupby(pd.Grouper(key='Time', freq=time_window))['Length'].sum()
        bandwidth_mbps = (bandwidth * 8) / (1024 * 1024)  # bytes → Mbps
        return bandwidth_mbps
    return None

def inject_anomalies(df, num_anomalies=500):
    """
    Injects synthetic anomalies into the DataFrame to simulate suspicious activity.
    """
    if df.empty:
        return df

    main_ip = df['Source_IP'].mode()[0]
    random_dest_ip = df['Destination_IP'].sample(1).iloc[0]
    common_ports = df['Destination_Port'].value_counts().index.tolist()[:5]

    anomaly_data = []
    
    # Calculate time range for injection
    start_time = df['Time'].min()
    end_time = df['Time'].max()

    for _ in range(num_anomalies):
        # Time for the anomaly, choose randomly from existing time range
        anomaly_time = start_time + (end_time - start_time) * random.random()

        anomaly_type = random.choice(['port_scan', 'high_volume', 'unusual_dest'])

        if anomaly_type == 'port_scan':
            for _ in range(random.randint(20, 50)):
                new_row = {
                    'Time': anomaly_time,
                    'Source_IP': main_ip,
                    'Destination_IP': random_dest_ip,
                    'Protocol': 'TCP',
                    'Length': random.randint(40, 60),
                    'Source_Port': random.randint(49152, 65535),
                    'Destination_Port': random.randint(1, 65535)
                }
                anomaly_data.append(new_row)

        elif anomaly_type == 'high_volume':
            for _ in range(random.randint(100, 300)):
                new_row = {
                    'Time': anomaly_time,
                    'Source_IP': '203.0.113.10',
                    'Destination_IP': main_ip,
                    'Protocol': 'TCP',
                    'Length': random.randint(40, 60),
                    'Source_Port': random.randint(49152, 65535),
                    'Destination_Port': random.choice(common_ports)
                }
                anomaly_data.append(new_row)

        elif anomaly_type == 'unusual_dest':
            for _ in range(random.randint(10, 25)):
                unusual_dest = f'198.51.100.{random.randint(1, 255)}'
                new_row = {
                    'Time': anomaly_time,
                    'Source_IP': main_ip,
                    'Destination_IP': unusual_dest,
                    'Protocol': 'UDP',
                    'Length': random.randint(100, 200),
                    'Source_Port': random.randint(49152, 65535),
                    'Destination_Port': random.randint(1, 65535)
                }
                anomaly_data.append(new_row)

    if anomaly_data:
        anomaly_df = pd.DataFrame(anomaly_data)
        cols_to_match = list(df.columns)
        anomaly_df = anomaly_df.reindex(columns=cols_to_match)
        df = pd.concat([df, anomaly_df], ignore_index=True)
        df = df.sort_values(by='Time').reset_index(drop=True)

    return df

# ==============================
# Main App
# ==============================

st.title("📡 Advanced Network Traffic Analysis & Anomaly Detection")

uploaded_file = st.file_uploader("Upload packet CSV", type=["csv"])

if uploaded_file is not None:
    df = pd.read_csv(uploaded_file)
    try:
        df["Time"] = pd.to_datetime(df["Time"], unit="s")
    except:
        df["Time"] = pd.to_datetime(df["Time"])

    required_cols = ['Time', 'Source_IP', 'Destination_IP', 'Protocol']
    missing_cols = [c for c in required_cols if c not in df.columns]
    if missing_cols:
        st.error(f"Missing required columns: {missing_cols}")
        st.stop()

    with st.expander("Analysis Controls"):
        col1, col2, col3 = st.columns(3)
        with col1:
            analysis_window = st.selectbox("Time Window for Analysis",
                                           ['30s', '1min', '5min', '10min'], index=1)
        with col2:
            anomaly_sensitivity = st.slider("Anomaly Detection Sensitivity",
                                            min_value=1.5, max_value=4.0, value=2.5, step=0.1)
        with col3:
            inject_simulated_anomalies = st.checkbox("Inject Simulated Anomalies (for testing)", value=False)
            num_anomalies_to_inject = st.number_input("Number of anomalies to inject", min_value=1, value=500)
    
    if inject_simulated_anomalies:
        df = inject_anomalies(df.copy(), num_anomalies=num_anomalies_to_inject)
        st.success("✅ Simulated anomalies have been injected into the dataset.")
        
    st.success(f"✅ File loaded successfully! {len(df)} packets analyzed")

    # ==============================
    # 1. Packets Over Time Analysis
    # ==============================
    st.header("📈 Packets Over Time Analysis")

    try:
        df["Time"] = pd.to_datetime(df["Time"], unit="s")
    except:
        df["Time"] = pd.to_datetime(df["Time"])

    packets_over_time = df.groupby(df["Time"].dt.floor("s")).size()
    fig, ax = plt.subplots(figsize=(14, 6))
    packets_over_time.plot(kind="line", marker="o", color="red", ax=ax, linewidth=2, markersize=6)
    ax.set_title("Packets Over Time", fontsize=14, fontweight='bold')
    ax.set_xlabel("Time", fontsize=12)
    ax.set_ylabel("Number of Packets", fontsize=12)
    ax.grid(True, alpha=0.7)
    import matplotlib.dates as mdates
    ax.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
    plt.xticks(rotation=45)
    plt.tight_layout()
    st.pyplot(fig)
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Average Packets/Second", f"{packets_over_time.mean():.1f}")
    with col2:
        st.metric("Peak Traffic", f"{packets_over_time.max()}")
    with col3:
        st.metric("Data Points", f"{len(packets_over_time)}")

    # ==============================
    # 2. Bandwidth Utilization
    # ==============================
    st.header("📊 Bandwidth Utilization")
    if "Length" in df.columns:
        try:
            df["Time"] = pd.to_datetime(df["Time"], unit="s")
        except:
            df["Time"] = pd.to_datetime(df["Time"])
        bandwidth = df.groupby(df["Time"].dt.floor("s"))["Length"].sum().reset_index()
        bandwidth["KB_per_sec"] = bandwidth["Length"] / 1024
        fig, ax = plt.subplots(figsize=(12, 6))
        ax.plot(bandwidth["Time"], bandwidth["KB_per_sec"], marker='o', linestyle='-', color='blue', linewidth=2, markersize=6)
        ax.set_title("Bandwidth Utilization Over Time", fontsize=14, fontweight='bold')
        ax.set_xlabel("Time", fontsize=12)
        ax.set_ylabel("Bandwidth (KB/sec)", fontsize=12)
        ax.grid(True, linestyle="--", alpha=0.7)
        import matplotlib.dates as mdates
        ax.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
        plt.xticks(rotation=45)
        plt.tight_layout()
        st.pyplot(fig)
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Average Bandwidth", f"{bandwidth['KB_per_sec'].mean():.2f} KB/sec")
        with col2:
            st.metric("Peak Bandwidth", f"{bandwidth['KB_per_sec'].max():.2f} KB/sec")
        with col3:
            st.metric("Data Points", f"{len(bandwidth)}")
    else:
        st.info("No packet length data available for bandwidth calculation")

    # ==============================
    # 3. Packet Length Distribution
    # ==============================
    st.header("📏 Packet Length Distribution")
    if 'Length' in df.columns:
        col1, col2 = st.columns(2)
        with col1:
            fig, ax = plt.subplots(figsize=(10, 6))
            df['Length'].hist(bins=50, ax=ax, alpha=0.7, color='skyblue', edgecolor='black')
            ax.set_xlabel('Packet Length (bytes)')
            ax.set_ylabel('Frequency')
            ax.set_title('Packet Length Distribution')
            ax.grid(True, alpha=0.3)
            st.pyplot(fig)
        with col2:
            st.subheader("Length Statistics")
            stats_data = {
                'Mean': f"{df['Length'].mean():.2f} bytes",
                'Median': f"{df['Length'].median():.2f} bytes",
                'Std Dev': f"{df['Length'].std():.2f} bytes",
                'Min': f"{df['Length'].min()} bytes",
                'Max': f"{df['Length'].max()} bytes",
                'Q1': f"{df['Length'].quantile(0.25):.2f} bytes",
                'Q3': f"{df['Length'].quantile(0.75):.2f} bytes"
            }
            for stat, value in stats_data.items():
                st.write(f"{stat}:** {value}")
            length_anomalies = detect_iqr_anomalies(df['Length'])
            if length_anomalies.any():
                st.warning(f"⚠ {length_anomalies.sum()} packets with unusual sizes detected")
                unusual_lengths = df[length_anomalies]['Length'].value_counts().head(10)
                st.write("Most common unusual lengths:")
                st.dataframe(unusual_lengths)
            else:
                st.success("✅ No unusual packet lengths detected")
    else:
        st.info("No packet length data available")

    # ==============================
    # 4. Protocol Distribution
    # ==============================
    st.header("🌐 Protocol Distribution")
    col1, col2 = st.columns(2)
    with col1:
        protocol_counts = df['Protocol'].value_counts()
        fig, ax = plt.subplots(figsize=(8, 8))
        colors = plt.cm.Set3(np.linspace(0, 1, len(protocol_counts)))
        wedges, texts, autotexts = ax.pie(protocol_counts.values, labels=protocol_counts.index, autopct='%1.1f%%', colors=colors, startangle=90)
        ax.set_title("Protocol Distribution")
        st.pyplot(fig)
    with col2:
        fig, ax = plt.subplots(figsize=(10, 6))
        protocol_counts.plot(kind='bar', ax=ax, color='lightcoral')
        ax.set_title("Protocol Counts")
        ax.set_xlabel("Protocol")
        ax.set_ylabel("Count")
        plt.xticks(rotation=45)
        plt.tight_layout()
        st.pyplot(fig)
        st.subheader("Protocol Statistics")
        total_protocols = len(protocol_counts)
        dominant_protocol = protocol_counts.index[0]
        dominant_percentage = (protocol_counts.iloc[0] / len(df)) * 100
        st.write(f"Total Protocols: {total_protocols}")
        st.write(f"Dominant Protocol: {dominant_protocol} ({dominant_percentage:.1f}%)")
        st.write(f"Protocol Diversity Index: {1 - (protocol_counts.iloc[0] / len(df)):.3f}")

    # ==============================
    # 5. Top 20 Analysis
    # ==============================
    st.header("🏆 Top 20 Analysis")
    st.subheader("Top 20 Source IPs")
    top_src_ips = df['Source_IP'].value_counts().head(20)
    fig, ax = plt.subplots(figsize=(12, 8))
    top_src_ips.plot(kind='barh', ax=ax, color='lightblue')
    ax.set_title("Top 20 Source IPs")
    ax.set_xlabel("Packet Count")
    plt.tight_layout()
    st.pyplot(fig)
    st.subheader("Top 20 Destination IPs")
    top_dst_ips = df['Destination_IP'].value_counts().head(20)
    fig, ax = plt.subplots(figsize=(12, 8))
    top_dst_ips.plot(kind='barh', ax=ax, color='lightgreen')
    ax.set_title("Top 20 Destination IPs")
    ax.set_xlabel("Packet Count")
    plt.tight_layout()
    st.pyplot(fig)
    if 'Source_Port' in df.columns:
        st.subheader("Top 20 Source Ports")
        top_src_ports = df['Source_Port'].value_counts().head(20)
        fig, ax = plt.subplots(figsize=(12, 8))
        top_src_ports.plot(kind='barh', ax=ax, color='lightsalmon')
        ax.set_title("Top 20 Source Ports")
        ax.set_xlabel("Packet Count")
        plt.tight_layout()
        st.pyplot(fig)
    else:
        st.info("Source Port data not available")

    # ==============================
    # 6. Real-time Metrics Dashboard
    # ==============================
    st.header("📊 Real-time Metrics")
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        total_packets = len(df)
        st.metric("Total Packets", f"{total_packets:,}")
    with col2:
        unique_src_ips = df['Source_IP'].nunique()
        unique_dst_ips = df['Destination_IP'].nunique()
        st.metric("Unique Source IPs", unique_src_ips)
        st.metric("Unique Dest IPs", unique_dst_ips)
    with col3:
        time_span = (df['Time'].max() - df['Time'].min()).total_seconds()
        avg_pps = total_packets / time_span if time_span > 0 else 0
        st.metric("Avg PPS", f"{avg_pps:.1f}")
        st.metric("Duration", f"{time_span:.1f}s")
    with col4:
        protocols = df['Protocol'].nunique()
        st.metric("Protocols", protocols)
        if 'Length' in df.columns:
            total_bytes = df['Length'].sum()
            st.metric("Total Bytes", f"{total_bytes:,}")
    
    # ==============================
    # 7. Anomaly Detection
    # ==============================
    st.header("🚨 Anomaly Detection")
    st.info("The following section focuses on detecting anomalies that are unusual for a personal computer.")

    # Suspicious IPs
    suspicious_ips_df = detect_suspicious_ips(df, time_window=analysis_window)
    if not suspicious_ips_df.empty:
        st.error("🚨 Suspicious Internal IP Activity Detected")
        st.dataframe(suspicious_ips_df)
    else:
        st.success("✅ No suspicious internal IP activity detected.")

    # Traffic volume anomalies
    traffic_volume, anomalies = detect_volume_anomalies(df, analysis_window)
    if anomalies.any():
        st.warning(f"⚠ {anomalies.sum()} traffic spikes detected")
        st.line_chart(traffic_volume)
    else:
        st.success("✅ No traffic volume anomalies")

    # Port scanning
    port_scans = detect_port_scanning(df, time_window=analysis_window)
    if not port_scans.empty:
        st.warning("⚠ Port Scanning Activity Detected")
        st.dataframe(port_scans)
    else:
        st.success("✅ No port scanning activity")

    # DoS/DDoS
    dos_attacks = detect_dos_attacks(df, time_window=analysis_window)
    if not dos_attacks.empty:
        st.error("🚨 Possible DoS/DDoS Attacks Detected")
        st.dataframe(dos_attacks)
    else:
        st.success("✅ No DoS/DDoS detected")

else:
    st.info("👆 Upload a packet capture CSV to start analysis.")
    st.subheader("Expected CSV Format")
    st.write("""
    Your CSV should contain the following columns:
    - Time: Timestamp (Unix timestamp or datetime string)
    - Source_IP: Source IP address
    - Destination_IP: Destination IP address
    - Protocol: Protocol (TCP, UDP, ICMP, etc.)
    - Length: Packet length in bytes (optional)
    - Source_Port: Source port (optional)
    - Destination_Port: Destination port (optional)
    """)
    st.subheader("Sample Data Format")
    sample_data = pd.DataFrame({
        'Time': ['2024-01-01 12:00:00', '2024-01-01 12:00:01', '2024-01-01 12:00:02'],
        'Source_IP': ['192.168.1.100', '10.0.0.1', '172.16.0.5'],
        'Destination_IP': ['8.8.8.8', '192.168.1.1', '10.0.0.100'],
        'Protocol': ['TCP', 'UDP', 'ICMP'],
        'Length': [1500, 512, 64],
        'Source_Port': [12345, 53, 0],
        'Destination_Port': [80, 53, 0]
    })
    st.dataframe(sample_data)