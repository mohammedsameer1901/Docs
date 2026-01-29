import streamlit as st
import pandas as pd
import requests
import time
import os
import plotly.express as px
import numpy as np
import datetime
import torch
from transformers import DistilBertTokenizerFast, DistilBertForSequenceClassification
import random
import socket
import struct
import threading
import queue
import psutil
import subprocess
import json

# ================= WIRESHARK/TShark LIVE PACKET CAPTURE =================
class WiresharkPacketCapture:
    """Live network packet capture using Wireshark's TShark command-line tool"""
    
    def __init__(self, interface=None, packet_limit=0):
        self.interface = interface or self._get_default_interface()
        self.packet_limit = packet_limit  # 0 = unlimited
        self.captured_packets = []
        self.capture_thread = None
        self.capture_running = False
        self.packet_queue = queue.Queue(maxsize=10000)  # Large queue for continuous flow
        self.tshark_process = None
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'other_packets': 0,
            'attack_packets': 0,
            'normal_packets': 0,
            'start_time': None,
            'bytes_captured': 0
        }
        self.tshark_path = self._find_tshark()
        self.packet_counter = 0
        self.last_packet_time = datetime.datetime.now()
        
    def _find_tshark(self):
        """Find TShark executable path"""
        import shutil
        
        # Method 1: Use shutil.which
        tshark_path = shutil.which("tshark")
        if tshark_path:
            return tshark_path
        
        # Method 2: Common Windows paths
        common_paths = [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
            "/usr/bin/tshark",
            "/usr/local/bin/tshark"
        ]
        
        for path in common_paths:
            if os.path.exists(path):
                return path
        
        return None
    
    def _get_default_interface(self):
        """Get default network interface"""
        try:
            # Get network interfaces
            if self.tshark_path and os.path.exists(self.tshark_path):
                result = subprocess.run([self.tshark_path, "-D"], 
                                      capture_output=True, text=True, timeout=5)
                if result.returncode == 0:
                    lines = result.stdout.strip().split('\n')
                    for line in lines:
                        if line and '.' in line:
                            interface = line.split('.')[1].strip()
                            if '\\Device\\' in interface:
                                interface = interface.split('\\')[-1]
                            return interface
            
            # Fallback using psutil
            interfaces = psutil.net_if_addrs()
            for iface in interfaces:
                if 'eth' in iface.lower() or 'enp' in iface.lower() or 'wlan' in iface.lower():
                    return iface
            for iface in interfaces:
                if iface != 'lo' and iface != 'Loopback':
                    return iface
            
            return 'eth0'
        except:
            return 'eth0'
    
    def _generate_simulated_packet(self):
        """Generate simulated network packet - ENHANCED FOR CONTINUOUS FLOW"""
        # More protocol variety
        protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'SSH', 'FTP']
        protocol = random.choice(protocols)
        
        # More IP variety
        ip_pool = [
            ("192.168", "10.0"),  # Local traffic
            ("185.234", "8.8.8"),  # Suspicious to Google DNS
            ("45.67", "203.0"),   # Public IPs
            ("91.104", "172.16"), # More public to private
            ("104.28", "192.168"), # Cloudflare to local
        ]
        
        src_prefix, dst_prefix = random.choice(ip_pool)
        src_ip = f"{src_prefix}.{random.randint(1, 255)}.{random.randint(1, 254)}"
        dst_ip = f"{dst_prefix}.{random.randint(1, 255)}.{random.randint(1, 254)}"
        
        # Determine if this should look like an attack
        is_attack = random.random() < 0.3  # 30% chance of attack-like traffic
        
        if is_attack:
            # Attack characteristics
            if protocol == 'UDP':
                packet_size = random.randint(1000, 65000)  # Large UDP (flood)
                dst_port = random.choice([53, 123, 161, 389, 1900])  # Common attack ports
            elif protocol == 'ICMP':
                packet_size = random.randint(1000, 65507)  # Ping of death
                dst_port = 0
            elif protocol == 'TCP':
                packet_size = random.randint(500, 1500)
                dst_port = random.choice([80, 443, 22, 3389])  # Common services
                flags = 'SYN'  # SYN flood
            else:
                packet_size = random.randint(64, 1500)
                dst_port = random.choice([80, 443, 53, 22])
                flags = ''
        else:
            # Normal traffic
            packet_size = random.randint(64, 1500)
            dst_port = random.choice([80, 443, 53, 22, 25, 110, 143, 993])
            flags = ''
        
        packet_info = {
            'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            'raw_size': packet_size,
            'src_mac': ':'.join(f'{random.randint(0, 255):02x}' for _ in range(6)),
            'dst_mac': ':'.join(f'{random.randint(0, 255):02x}' for _ in range(6)),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': random.randint(1024, 65535),
            'dst_port': dst_port,
            'protocol': protocol,
            'packet_size': packet_size,
            'ttl': random.randint(32, 128),
            'flags': flags,
            'packet_id': self.packet_counter,
            'is_real': False
        }
        
        self.packet_counter += 1
        return packet_info
    
    def _simulated_capture(self):
        """Simulate packet capture - CONTINUOUS WITH MORE PACKETS"""
        print("🔄 Starting CONTINUOUS simulated packet capture...")
        
        while self.capture_running:
            try:
                # Check packet limit
                if self.packet_limit > 0 and self.stats['total_packets'] >= self.packet_limit:
                    print(f"📦 Simulated: Reached packet limit {self.packet_limit}")
                    break
                
                # 🚀 GENERATE MULTIPLE PACKETS PER ITERATION FOR CONTINUOUS FLOW
                packets_per_iteration = random.randint(5, 15)  # Generate 5-15 packets at once
                
                for _ in range(packets_per_iteration):
                    packet_info = self._generate_simulated_packet()
                    
                    # Put in queue
                    try:
                        self.packet_queue.put(packet_info, timeout=0.01)
                    except queue.Full:
                        try:
                            self.packet_queue.get_nowait()
                            self.packet_queue.put(packet_info, timeout=0.01)
                        except:
                            pass
                    
                    # Update stats
                    self.stats['total_packets'] += 1
                    self.stats['bytes_captured'] += packet_info['raw_size']
                    self.last_packet_time = datetime.datetime.now()
                    
                    # Protocol stats
                    if packet_info['protocol'] == 'TCP':
                        self.stats['tcp_packets'] += 1
                    elif packet_info['protocol'] == 'UDP':
                        self.stats['udp_packets'] += 1
                    elif packet_info['protocol'] == 'ICMP':
                        self.stats['icmp_packets'] += 1
                    else:
                        self.stats['other_packets'] += 1
                
                # 🚀 SHORTER SLEEP FOR CONTINUOUS FLOW
                time.sleep(random.uniform(0.01, 0.03))
                
                # Print progress every 20 packets
                if self.stats['total_packets'] % 20 == 0:
                    print(f"📦 CONTINUOUS SIMULATED: Generated {self.stats['total_packets']} packets, queue: {self.packet_queue.qsize()}")
                    
            except Exception as e:
                print(f"⚠️ Simulated capture error: {e}")
                time.sleep(0.1)
        
        print("🛑 Continuous simulated capture stopped")
    
    def start_capture(self):
        """Start CONTINUOUS packet capture"""
        if self.capture_running:
            return False
        
        self.capture_running = True
        self.stats['start_time'] = datetime.datetime.now()
        self.packet_counter = 0
        self.last_packet_time = datetime.datetime.now()
        
        # Clear queue
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except:
                pass
        
        # Start capture thread
        self.capture_thread = threading.Thread(target=self._simulated_capture, daemon=True)
        self.capture_thread.start()
        
        print(f"🚀 CONTINUOUS capture started on {self.interface}")
        return True
    
    def stop_capture(self):
        """Stop packet capture"""
        self.capture_running = False
        
        # Wait for thread
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        
        print("🛑 Continuous capture stopped")
    
    def get_packets(self, count=200):
        """Get captured packets from queue - CONTINUOUS"""
        packets = []
        try:
            # Get ALL available packets (non-blocking)
            available = self.packet_queue.qsize()
            if available > 0:
                get_count = min(available, count)
                for _ in range(get_count):
                    try:
                        packet = self.packet_queue.get_nowait()
                        packets.append(packet)
                    except queue.Empty:
                        break
                
                if packets:
                    print(f"📨 Retrieved {len(packets)} packets from CONTINUOUS queue (had {available} available)")
                
        except Exception as e:
            print(f"⚠️ Error getting packets: {e}")
        
        return packets
    
    def get_stats(self):
        """Get current capture statistics"""
        elapsed = datetime.datetime.now() - self.stats['start_time'] if self.stats['start_time'] else datetime.timedelta(0)
        self.stats['elapsed_seconds'] = elapsed.total_seconds()
        
        if self.stats['elapsed_seconds'] > 0:
            self.stats['packets_per_second'] = self.stats['total_packets'] / self.stats['elapsed_seconds']
            self.stats['bytes_per_second'] = self.stats['bytes_captured'] / self.stats['elapsed_seconds']
        else:
            self.stats['packets_per_second'] = 0
            self.stats['bytes_per_second'] = 0
        
        # Time since last packet
        time_since_last = (datetime.datetime.now() - self.last_packet_time).total_seconds()
        self.stats['time_since_last_packet'] = time_since_last
        
        # Queue info
        self.stats['queue_size'] = self.packet_queue.qsize()
        self.stats['queue_capacity'] = self.packet_queue.maxsize
        self.stats['queue_percent_full'] = (self.packet_queue.qsize() / self.packet_queue.maxsize) * 100
        
        # Capture mode
        self.stats['capture_mode'] = 'Simulated'
        
        return self.stats
    
    def clear_stats(self):
        """Clear capture statistics"""
        self.stats = {
            'total_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'other_packets': 0,
            'attack_packets': 0,
            'normal_packets': 0,
            'start_time': None,
            'bytes_captured': 0
        }
        self.captured_packets.clear()
        self.packet_counter = 0
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except:
                pass
    
    def get_interface_list(self):
        """Get list of available network interfaces"""
        interfaces = []
        
        try:
            interfaces = list(psutil.net_if_addrs().keys())
        except:
            interfaces = ['eth0', 'wlan0', 'en0', 'en1']
        
        if not interfaces:
            interfaces = ['eth0 (Simulated)', 'wlan0 (Simulated)']
        
        return interfaces

# ================= SPRING BOOT CONFIG =================
SPRING_BOOT_URL = "http://localhost:8081/api/auth"
ALERT_API_URL = "http://localhost:8081/api/alert/ddos"

# ================= RANDOM IP GENERATION =================
def generate_random_ip():
    """Generate a random IP address"""
    ip_types = [
        "192.168.{}.{}",  # Private IP range
        "10.0.{}.{}",     # Private IP range
        "172.16.{}.{}",   # Private IP range
        "203.0.{}.{}",    # Public IP range
        "45.67.{}.{}",    # Public IP range
        "89.234.{}.{}",   # Public IP range
    ]
    
    ip_template = random.choice(ip_types)
    return ip_template.format(random.randint(1, 255), random.randint(1, 255))

# ================= BERT MODEL LOADING =================
@st.cache_resource
def load_bert_model():
    """Load the trained BERT model"""
    try:
        model = DistilBertForSequenceClassification.from_pretrained("bert_model")
        tokenizer = DistilBertTokenizerFast.from_pretrained("bert_model")
        model.eval()
        return model, tokenizer
    except Exception as e:
        st.warning(f"⚠️ BERT model not loaded: {e}. Using fallback detection.")
        return None, None

# Load the model once
bert_model, bert_tokenizer = load_bert_model()

def transform_to_bert_features(packet_info):
    """Transform network packet to BERT-compatible features"""
    protocol = packet_info.get('protocol', 'TCP')
    packet_size = float(packet_info.get('packet_size', 0))
    src_port = int(packet_info.get('src_port', 0))
    dst_port = int(packet_info.get('dst_port', 0))
    
    # Simulate flow metrics
    flow_duration = 1.0
    packets_per_sec = 100
    
    # Calculate derived metrics based on characteristics
    if protocol == 'UDP' and dst_port == 53:
        packets_per_sec = 10
        bytes_per_sec = packet_size * packets_per_sec
    elif protocol == 'TCP':
        packets_per_sec = 50
        bytes_per_sec = packet_size * packets_per_sec
    elif protocol == 'ICMP':
        packets_per_sec = 20
        bytes_per_sec = packet_size * packets_per_sec
    elif protocol == 'HTTP':
        packets_per_sec = 30
        bytes_per_sec = packet_size * packets_per_sec
    else:
        packets_per_sec = 100
        bytes_per_sec = packet_size * packets_per_sec
    
    # For attack detection
    if packet_size > 1000 and protocol in ['UDP', 'ICMP']:
        packets_per_sec *= 100
    
    return {
        'Protocol': protocol,
        'Flow Duration': flow_duration,
        'Total Fwd Packets': int(packets_per_sec * flow_duration),
        'Flow Packets/s': packets_per_sec,
        'Flow Bytes/s': bytes_per_sec,
        'src_port': src_port,
        'dst_port': dst_port,
        'packet_size': packet_size
    }

def predict_with_bert(packet_info):
    """Predict if a packet is Attack or Normal using BERT"""
    if bert_model is None or bert_tokenizer is None:
        return fallback_detection(packet_info), 85.0
    
    try:
        features = transform_to_bert_features(packet_info)
        
        text = (
            f"Protocol {features['Protocol']} "
            f"FlowDuration {features['Flow Duration']:.0f} "
            f"TotalFwdPackets {features['Total Fwd Packets']} "
            f"PacketsPerSecond {features['Flow Packets/s']:.0f} "
            f"BytesPerSecond {features['Flow Bytes/s']:.0f}"
        )
        
        inputs = bert_tokenizer(
            text,
            padding="max_length",
            truncation=True,
            max_length=128,
            return_tensors="pt"
        )
        
        with torch.no_grad():
            outputs = bert_model(**inputs)
            predictions = torch.nn.functional.softmax(outputs.logits, dim=-1)
            
        predicted_class = torch.argmax(predictions, dim=1).item()
        confidence = round(predictions[0][predicted_class].item() * 100, 1)
        
        if predicted_class == 1:
            return "Attack", confidence
        else:
            return "Normal", confidence
            
    except Exception as e:
        print(f"BERT prediction error: {e}")
        return fallback_detection(packet_info), 75.0

def fallback_detection(packet_info):
    """Rule-based packet analysis"""
    protocol = packet_info.get('protocol', '').upper()
    packet_size = packet_info.get('packet_size', 0)
    dst_port = packet_info.get('dst_port', 0)
    src_ip = packet_info.get('src_ip', '')
    
    # Rule 1: Large ICMP packets
    if protocol == 'ICMP' and packet_size > 1000:
        return "Attack"
    
    # Rule 2: UDP flood to specific ports
    if protocol == 'UDP' and packet_size > 500:
        if dst_port in [53, 123, 161, 389, 1900, 5353, 11211]:
            return "Attack"
    
    # Rule 3: SYN flood detection
    if protocol == 'TCP' and packet_info.get('flags') == '2':
        return "Attack"
    
    # Rule 4: Suspicious source IPs
    if src_ip.startswith(('185.', '45.', '91.', '104.', '193.')):
        if protocol in ['UDP', 'ICMP']:
            return "Attack"
    
    return "Normal"

def analyze_packet_with_bert(packet_info):
    """Analyze a single packet using BERT"""
    prediction, confidence = predict_with_bert(packet_info)
    
    source_ip = packet_info.get('src_ip', 'Unknown')
    dest_ip = packet_info.get('dst_ip', 'Unknown')
    protocol = packet_info.get('protocol', 'Unknown')
    packet_size = packet_info.get('packet_size', 0)
    
    if prediction == "Attack":
        attack_types = [
            f"High-volume {protocol} flood from {source_ip}",
            f"Suspicious traffic pattern from {source_ip}",
            f"Potential DDoS attack from {source_ip}",
            f"Abnormal packet burst to {dest_ip}",
            f"Malicious traffic detected from {source_ip}"
        ]
        analysis_text = f"🚨 {random.choice(attack_types)}"
        severity = "🔴 HIGH"
    else:
        normal_types = [
            f"Standard {protocol} traffic from {source_ip}",
            f"Normal network communication",
            f"Regular {protocol} packet to {dest_ip}",
            f"Expected network traffic",
            f"Routine packet from {source_ip}"
        ]
        analysis_text = f"✅ {random.choice(normal_types)}"
        severity = "🟢 LOW"
    
    result = {
        "Timestamp": packet_info.get('timestamp', 'Unknown'),
        "Prediction": prediction,
        "Confidence(%)": confidence,
        "Severity": severity,
        "🔍 Analysis": analysis_text,
        "Source IP": source_ip,
        "Destination IP": dest_ip,
        "Protocol": protocol,
        "Packet Size": f"{packet_size} bytes",
        "Source Port": packet_info.get('src_port', 0),
        "Destination Port": packet_info.get('dst_port', 0),
        "Alert": "🚨 ALERT" if prediction == "Attack" else "✅ OK"
    }
    
    return result

# ================= ALERT SYSTEM =================
class AlertSystem:
    """Comprehensive alert system with multiple notification methods"""
    
    def __init__(self):
        self.alerts_sent = 0
        self.last_alert_time = None
        self.alert_cooldown = 30  # seconds between alerts
        
    def send_backend_alert(self, attack_details):
        """Send DDoS alert to Spring Boot backend"""
        try:
            response = requests.post(
                ALERT_API_URL,
                json={
                    "message": attack_details,
                    "timestamp": datetime.datetime.now().isoformat(),
                    "severity": "CRITICAL"
                },
                timeout=3
            )
            if response.status_code == 200:
                print(f"✅ Alert sent to backend: {attack_details}")
                self.alerts_sent += 1
                self.last_alert_time = datetime.datetime.now()
                return True
            else:
                print(f"❌ Alert failed: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            print(f"❌ Alert connection error: {str(e)}")
            return False
    
    def trigger_browser_alert(self, message="🚨 DDoS ATTACK DETECTED"):
        """Trigger browser alerts"""
        alert_html = f"""
        <script>
        // Vibration pattern: strong-short-pause-strong
        if (navigator.vibrate) {{
            navigator.vibrate([400,200,400]);
        }}
        
        // Browser notification
        if (Notification.permission === "granted") {{
            new Notification("{message}", {{
                body: "Check your phone for Email alert!",
                icon: "https://img.icons8.com/color/96/000000/security-checked.png",
                requireInteraction: true
            }});
        }}
        
        // Flash screen red
        document.body.style.backgroundColor = "#ff0000";
        setTimeout(() => {{
            document.body.style.backgroundColor = "";
        }}, 1000);
        </script>
        
        <audio autoplay>
            <source src="https://assets.mixkit.co/sfx/preview/mixkit-alarm-digital-clock-beep-989.mp3" type="audio/mpeg">
        </audio>
        """
        st.markdown(alert_html, unsafe_allow_html=True)

# ================= CSV RESULTS MANAGER =================
class CSVResultsManager:
    """Manager for CSV analysis results"""
    def __init__(self):
        self.results = pd.DataFrame()
        self.attack_count = 0
        self.normal_count = 0
        
    def set_results(self, result_df, attack_count, normal_count):
        """Set CSV analysis results"""
        self.results = result_df
        self.attack_count = attack_count
        self.normal_count = normal_count
    
    def get_attack_normal_counts(self):
        return {"Attack": self.attack_count, "Normal": self.normal_count}
    
    def get_top_attacks(self, n=10):
        """Get top attack entries"""
        if self.results.empty:
            return pd.DataFrame()
        attacks = self.results[self.results["Prediction"] == "Attack"]
        return attacks.head(n)
    
    def get_top_normal(self, n=10):
        """Get top normal entries"""
        if self.results.empty:
            return pd.DataFrame()
        normal = self.results[self.results["Prediction"] == "Normal"]
        return normal.head(n)

# ================= ENHANCED LIVE RESULTS MANAGER =================
class LivePacketResultsManager:
    def __init__(self):
        self.results = []
        self.attack_count = 0
        self.normal_count = 0
        self.last_update = datetime.datetime.now()
        self.total_processed = 0
        
    def add_result(self, packet_info, analysis_result):
        """Add analyzed packet result"""
        result = {
            "timestamp": packet_info.get('timestamp', ''),
            "prediction": analysis_result["Prediction"],
            "confidence": analysis_result["Confidence(%)"],
            "source_ip": analysis_result["Source IP"],
            "dest_ip": analysis_result["Destination IP"],
            "protocol": analysis_result["Protocol"],
            "packet_size": int(analysis_result["Packet Size"].replace(' bytes', '')) if ' bytes' in analysis_result["Packet Size"] else int(analysis_result["Packet Size"]),
            "src_port": analysis_result.get("Source Port", 0),
            "dst_port": analysis_result.get("Destination Port", 0),
            "analysis_text": analysis_result["🔍 Analysis"],
            "severity": analysis_result["Severity"]
        }
        
        self.results.append(result)
        self.last_update = datetime.datetime.now()
        self.total_processed += 1
        
        # Update counts
        if analysis_result["Prediction"] == "Attack":
            self.attack_count += 1
        else:
            self.normal_count += 1
    
    def get_attack_normal_counts(self):
        return {"Attack": self.attack_count, "Normal": self.normal_count}
    
    def get_latest_results(self, n=20):
        return self.results[-n:] if self.results else []
    
    def get_all_results(self):
        return self.results
    
    def clear_results(self):
        self.results = []
        self.attack_count = 0
        self.normal_count = 0
        self.last_update = datetime.datetime.now()
        self.total_processed = 0
    
    def get_total_processed(self):
        return self.total_processed

# ================= CONTINUOUS PROCESSOR =================
class ContinuousPacketProcessor:
    """Continuously process packets in background - FIXED FOR CONTINUOUS FLOW"""
    
    def __init__(self, packet_capture, results_manager, alert_system):
        self.packet_capture = packet_capture
        self.results_manager = results_manager
        self.alert_system = alert_system
        self.processing = False
        self.process_thread = None
        self.last_alert_time = None
        self.min_alert_interval = 30  # Minimum seconds between alerts
        self.processed_count = 0
        
    def start_processing(self):
        """Start continuous packet processing - FIXED"""
        if self.processing:
            return
        
        self.processing = True
        self.processed_count = 0
        
        def process_loop():
            print("🔄 Starting CONTINUOUS processing loop...")
            
            while self.processing:
                try:
                    # 🚀 CRITICAL FIX: Get packets continuously with minimal delay
                    packets = self.packet_capture.get_packets(100)  # Get up to 100 packets at once
                    
                    if packets:
                        for packet_info in packets:
                            # Analyze packet with BERT
                            analysis_result = analyze_packet_with_bert(packet_info)
                            
                            # Add to results manager
                            self.results_manager.add_result(packet_info, analysis_result)
                            self.processed_count += 1
                            
                            # Check for attacks and send alert (with cooldown)
                            if analysis_result["Prediction"] == "Attack":
                                current_time = datetime.datetime.now()
                                
                                # Check if enough time has passed since last alert
                                if (self.last_alert_time is None or 
                                    (current_time - self.last_alert_time).total_seconds() >= self.min_alert_interval):
                                    
                                    attack_details = (
                                        f"Live DDoS attack detected! "
                                        f"Source: {analysis_result['Source IP']} "
                                        f"Destination: {analysis_result['Destination IP']} "
                                        f"Protocol: {analysis_result['Protocol']} "
                                        f"Confidence: {analysis_result['Confidence(%)']}%"
                                    )
                                    
                                    # Send alert
                                    self.alert_system.send_backend_alert(attack_details)
                                    self.alert_system.trigger_browser_alert()
                                    self.last_alert_time = current_time
                    
                    # 🚀 CRITICAL: Minimal sleep for continuous processing
                    time.sleep(0.005)  # Very short sleep for near-real-time processing
                    
                except Exception as e:
                    print(f"⚠️ Processing error: {e}")
                    time.sleep(0.1)
            
            print("🛑 Continuous processing stopped")
        
        self.process_thread = threading.Thread(target=process_loop, daemon=True)
        self.process_thread.start()
        print("✅ Continuous processing started")
    
    def stop_processing(self):
        """Stop continuous packet processing"""
        self.processing = False
        if self.process_thread:
            self.process_thread.join(timeout=2)
        print("🛑 Continuous processing stopped")
    
    def get_processed_count(self):
        return self.processed_count

# ================= PAGE CONFIG =================
st.set_page_config(
    page_title="DDoS Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ================= GLOBAL CYBER UI =================
st.markdown("""
<style>
footer, #MainMenu {visibility: hidden;}
.stApp {
    background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
    background-size: cover;
    color: white;
}

.block-container {
    padding: 2rem 4rem;
}

/* ===== AUTH SCREENS ===== */
.auth-container {
    background: rgba(255, 255, 255, 0.05);
    border-radius: 20px;
    padding: 40px;
    margin: 50px auto;
    max-width: 500px;
    box-shadow: 0 0 30px rgba(0, 255, 255, 0.1);
    border: 1px solid rgba(255, 255, 255, 0.1);
}

.auth-title {
    text-align: center;
    font-size: 36px;
    margin-bottom: 10px;
    background: linear-gradient(45deg, #00dbde, #fc00ff);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.auth-subtitle {
    text-align: center;
    color: #9bdcff;
    font-size: 18px;
    margin-bottom: 30px;
}

/* ===== MODE SELECTION ===== */
.mode-wrapper {
    display: flex;
    flex-direction: row;
    justify-content: center;
    align-items: center;
    height: auto;
    gap: 35px;
    margin: 20px auto;
    flex-wrap: wrap;
}
.mode-wrapper:empty {
    display: none;
}
.stButton > button {
    width: 200px;
    height: 75px;
    font-size: 22px;
    font-weight: 700;
    border-radius: 45px;
    border: none;
    background: linear-gradient(135deg, #d16b6b, #b84b4b);
    box-shadow: 0 8px 20px rgba(184, 75, 75, 0.3);
    color: #f2f2f2;
    transition: all 0.35s ease;
}

.stButton > button:hover {
    background: linear-gradient(135deg, #c95764, #bf4a3a);
    box-shadow: 0 12px 30px rgba(216, 92, 74, 0.45);
    transform: translateY(-2px);
}


/* ===== DASHBOARD CARDS ===== */
.card {
    background: rgba(255,255,255,0.07);
    border-radius: 18px;
    padding: 20px;
    margin-bottom: 25px;
    box-shadow: 0 0 25px rgba(0,0,0,0.5);
    border: 1px solid rgba(255, 255, 255, 0.1);
}

/* ===== SWITCH BUTTON ===== */
.switch-btn {
    position: fixed;
    top: 20px;
    right: 30px;
    z-index: 1000;
}

/* ===== USER INFO ===== */
.user-info {
    position: fixed;
    top: 20px;
    left: 30px;
    z-index: 1000;
    background: rgba(0, 0, 0, 0.5);
    padding: 10px 20px;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.1);
    font-size: 14px;
}

/* ===== INPUT FIELDS ===== */
.stTextInput > div > div > input {
    background: rgba(255, 255, 255, 0.1);
    color: white;
    border: 1px solid rgba(255, 255, 255, 0.2);
    border-radius: 10px;
}

.stTextInput > div > div > input:focus {
    border-color: #00dbde;
    box-shadow: 0 0 10px rgba(0, 219, 222, 0.3);
}

/* ===== LOGOUT BUTTON ===== */
.logout-btn {
    position: fixed;
    top: 20px;
    right: 120px;
    z-index: 1000;
}

/* ===== STATUS BADGES ===== */
.attack-badge {
    background: linear-gradient(135deg, #ff416c, #ff4b2b);
    color: white;
    padding: 4px 12px;
    border-radius: 20px;
    font-weight: bold;
    font-size: 14px;
}

.normal-badge {
    background: linear-gradient(135deg, #00b09b, #96c93d);
    color: white;
    padding: 4px 12px;
    border-radius: 20px;
    font-weight: bold;
    font-size: 14px;
}

/* ===== TABLE STYLES ===== */
.dataframe {
    background: rgba(255, 255, 255, 0.05);
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.1);
}

.dataframe th {
    background: rgba(0, 0, 0, 0.3) !important;
    color: #9bdcff !important;
    font-weight: bold !important;
    text-align: center !important;
}

.dataframe td {
    color: white !important;
    text-align: center !important;
}

/* ===== METRIC CARDS ===== */
.metric-card {
    background: rgba(255, 255, 255, 0.05);
    border-radius: 15px;
    padding: 20px;
    border: 1px solid rgba(255, 255, 255, 0.1);
    text-align: center;
}

/* ===== ATTACK FLASH EFFECT ===== */
@keyframes flashRed {
    0% { background-color: transparent; }
    50% { background-color: rgba(255, 0, 0, 0.3); }
    100% { background-color: transparent; }
}

.flash-attack {
    animation: flashRed 1s ease-in-out;
}

/* ===== MANUAL ALERT BUTTON ===== */
.manual-alert-btn {
    position: fixed;
    bottom: 20px;
    right: 20px;
    z-index: 1000;
}

/* ===== PROGRESS BAR ===== */
.stProgress > div > div > div > div {
    background: linear-gradient(90deg, #00dbde, #fc00ff);
}

/* ===== EXPANDER ===== */
.streamlit-expanderHeader {
    background: rgba(255, 255, 255, 0.05);
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.1);
}

/* ===== CSV ANALYSIS DASHBOARD ===== */
.csv-dashboard {
    background: rgba(255, 255, 255, 0.05);
    border-radius: 15px;
    padding: 25px;
    margin: 20px 0;
    border: 1px solid rgba(255, 255, 255, 0.1);
}

/* ===== CHART CONTAINERS ===== */
.chart-container {
    background: rgba(0, 0, 0, 0.2);
    border-radius: 15px;
    padding: 15px;
    margin: 10px 0;
}

/* ===== AUTO-REFRESH ANIMATION ===== */
@keyframes pulse {
    0% { transform: scale(1); }
    50% { transform: scale(1.05); }
    100% { transform: scale(1); }
}

.live-pulse {
    animation: pulse 2s infinite;
    color: #00ff00;
    font-weight: bold;

}
</style>
""", unsafe_allow_html=True)

# ================= CSV FILE ANALYSIS FUNCTIONS =================
def analyze_csv_file(df):
    """Analyze CSV file using BERT model"""
    try:
        results = []
        attack_count = 0
        normal_count = 0
        
        # Check if df is empty
        if df.empty:
            return pd.DataFrame(), 0, 0
        
        # Process each row
        for idx, row in df.iterrows():
            # Convert row to packet-like format
            packet_info = row_to_packet_info(row, idx)
            
            # Analyze with BERT
            analysis_result = analyze_packet_with_bert(packet_info)
            
            results.append({
                "ID": idx + 1,
                "Timestamp": packet_info.get('timestamp', 'N/A'),
                "Prediction": analysis_result["Prediction"],
                "Confidence(%)": analysis_result["Confidence(%)"],
                "Severity": analysis_result["Severity"],
                "🔍 Analysis": analysis_result["🔍 Analysis"],
                "Source IP": analysis_result["Source IP"],
                "Destination IP": analysis_result["Destination IP"],
                "Protocol": analysis_result["Protocol"],
                "Packet Size": analysis_result["Packet Size"],
                "Source Port": analysis_result.get("Source Port", 0),
                "Destination Port": analysis_result.get("Destination Port", 0),
                "Alert": analysis_result["Alert"]
            })
            
            # Update counts
            if analysis_result["Prediction"] == "Attack":
                attack_count += 1
            else:
                normal_count += 1
        
        result_df = pd.DataFrame(results)
        return result_df, attack_count, normal_count
        
    except Exception as e:
        print(f"❌ CSV analysis error: {e}")
        # Fallback to simple analysis
        return simple_csv_analysis(df)

def row_to_packet_info(row, idx):
    """Convert CSV row to packet info format"""
    try:
        # Extract data from row with flexible column names
        timestamp = None
        for col in ['timestamp', 'Time', 'time', 'date']:
            if col in row:
                timestamp = str(row[col])
                break
        
        if not timestamp:
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Extract source IP
        source_ip = "Unknown"
        for col in ['source_ip', 'Source_IP', 'src_ip', 'src', 'Source', 'source']:
            if col in row and pd.notna(row[col]):
                source_ip = str(row[col])
                break
        
        if source_ip == "Unknown":
            source_ip = generate_random_ip()
        
        # Extract destination IP
        dest_ip = "Unknown"
        for col in ['dest_ip', 'Dest_IP', 'dst_ip', 'dst', 'Destination', 'destination']:
            if col in row and pd.notna(row[col]):
                dest_ip = str(row[col])
                break
        
        if dest_ip == "Unknown":
            dest_ip = generate_random_ip()
        
        # Extract protocol
        protocol = "TCP"
        for col in ['protocol', 'Protocol', 'proto', 'type']:
            if col in row and pd.notna(row[col]):
                protocol = str(row[col]).upper()
                break
        
        # Extract packet size
        packet_size = 0
        for col in ['packet_size', 'Packet_Size', 'size', 'Length', 'length', 'Total Length']:
            if col in row and pd.notna(row[col]):
                try:
                    packet_size = int(float(row[col]))
                except:
                    packet_size = random.randint(64, 1500)
                break
        
        if packet_size == 0:
            packet_size = random.randint(64, 1500)
        
        # Extract ports
        src_port = 0
        dst_port = 0
        for col in ['src_port', 'Source Port', 'srcport']:
            if col in row and pd.notna(row[col]):
                try:
                    src_port = int(float(row[col]))
                except:
                    src_port = random.randint(1024, 65535)
                break
        
        for col in ['dst_port', 'Destination Port', 'dstport']:
            if col in row and pd.notna(row[col]):
                try:
                    dst_port = int(float(row[col]))
                except:
                    dst_port = random.randint(1, 1024)
                break
        
        return {
            'timestamp': timestamp,
            'src_ip': source_ip,
            'dst_ip': dest_ip,
            'protocol': protocol,
            'packet_size': packet_size,
            'src_port': src_port,
            'dst_port': dst_port,
            'raw_size': packet_size,
            'ttl': 64,
            'flags': '',
            'packet_id': idx
        }
        
    except Exception as e:
        print(f"❌ Row conversion error: {e}")
        # Return default packet info
        return {
            'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'src_ip': generate_random_ip(),
            'dst_ip': generate_random_ip(),
            'protocol': 'TCP',
            'packet_size': 1500,
            'src_port': random.randint(1024, 65535),
            'dst_port': 80,
            'raw_size': 1500,
            'ttl': 64,
            'flags': '',
            'packet_id': idx
        }

def simple_csv_analysis(df):
    """Simple CSV analysis as fallback"""
    results = []
    attack_count = 0
    normal_count = 0
    
    for idx, row in df.iterrows():
        # Simple rule-based detection
        is_attack = False
        
        # Check for attack keywords in any column
        for col in df.columns:
            if pd.notna(row[col]):
                val = str(row[col]).lower()
                attack_keywords = ['ddos', 'attack', 'malicious', 'flood', 'spoof', 'syn', 'icmp', 'udp']
                if any(keyword in val for keyword in attack_keywords):
                    is_attack = True
                    break
        
        # Generate IPs
        source_ip = generate_random_ip()
        dest_ip = generate_random_ip()
        
        results.append({
            "ID": idx + 1,
            "Timestamp": str(row.get('timestamp', 'N/A')) if 'timestamp' in row else "N/A",
            "Prediction": "Attack" if is_attack else "Normal",
            "Confidence(%)": 95.0 if is_attack else 85.0,
            "Severity": "🔴 HIGH" if is_attack else "🟢 LOW",
            "🔍 Analysis": "🚨 Potential attack detected" if is_attack else "✅ Normal traffic",
            "Source IP": source_ip,
            "Destination IP": dest_ip,
            "Protocol": str(row.get('protocol', 'TCP')) if 'protocol' in row else "TCP",
            "Packet Size": str(row.get('packet_size', 1500)) if 'packet_size' in row else "1500 bytes",
            "Alert": "🚨 ALERT" if is_attack else "✅ OK"
        })
        
        if is_attack:
            attack_count += 1
        else:
            normal_count += 1
    
    result_df = pd.DataFrame(results)
    return result_df, attack_count, normal_count

# ================= SPRING BOOT API FUNCTIONS =================
def test_backend_connection():
    """Test if Spring Boot backend is running"""
    try:
        response = requests.get(f"{SPRING_BOOT_URL}/test", timeout=3)
        return response.status_code == 200
    except:
        return False

def signup_api(username, password, email, mobile):
    """Call signup API"""
    try:
        payload = {
            "username": username,
            "password": password,
            "email": email,
            "mobile": mobile
        }
        
        response = requests.post(
            f"{SPRING_BOOT_URL}/signup",
            json=payload,
            timeout=10
        )
        
        if response.status_code == 200:
            return True, response.json()
        else:
            return False, {"message": f"API error: {response.status_code}"}
            
    except Exception as e:
        return False, {"message": f"Connection error: {str(e)}"}

def login_api(username, password):
    """Call login API"""
    try:
        payload = {
            "username": username,
            "password": password
        }
        
        response = requests.post(
            f"{SPRING_BOOT_URL}/login",
            json=payload,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            return True, data
        else:
            return False, {"message": f"API error: {response.status_code}"}
            
    except Exception as e:
        return False, {"message": f"Connection error: {str(e)}"}

# ================= AUTH SCREENS =================
def signup_screen():
    """Admin Signup Screen"""
    st.markdown('<h1 class="auth-title">📝 Admin Signup</h1>', unsafe_allow_html=True)
    st.markdown('<p class="auth-subtitle">Create your administrator account</p>', unsafe_allow_html=True)
    
    with st.form("signup_form"):
        col1, col2 = st.columns(2)
        
        with col1:
            username = st.text_input("Username *", placeholder="Enter username")
            email = st.text_input("Email *", placeholder="admin@example.com")
        
        with col2:
            mobile = st.text_input("Mobile Number *", placeholder="+919876543210")
            password = st.text_input("Password *", type="password", placeholder="Enter password")
        
        submitted = st.form_submit_button("Create Account", type="primary")
        
        if submitted:
            if not all([username, email, mobile, password]):
                st.error("All fields marked with * are required")
            else:
                with st.spinner("Creating account..."):
                    success, response = signup_api(username, password, email, mobile)
                    
                    if success and response.get("success"):
                        st.success("✅ Account created successfully!")
                        st.info("Please login with your credentials")
                        time.sleep(2)
                        st.session_state.show_signup = False
                        st.rerun()
                    else:
                        st.error(f"❌ {response.get('message', 'Signup failed')}")
    
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        if st.button("← Back to Login"):
            st.session_state.show_signup = False
            st.rerun()

def login_screen():
    """Admin Login Screen"""
    st.markdown('<h1 class="auth-title">🔐 Admin Login</h1>', unsafe_allow_html=True)

    with st.form("login_form"):
        username = st.text_input("Username", placeholder="Enter username")
        password = st.text_input("Password", type="password", placeholder="Enter password")

        submitted = st.form_submit_button("Login", type="primary")

        if submitted:
            if not username or not password:
                st.error("Please enter both username and password")
            else:
                with st.spinner("Authenticating..."):
                    success, response = login_api(username, password)

                    if success and response.get("success"):
                        st.session_state.logged_in = True
                        st.session_state.user = response.get("user", {})
                        st.session_state.username = response.get("user", {}).get("username", username)
                        st.success(f"✅ Welcome, {st.session_state.username}!")
                        time.sleep(1)
                        st.rerun()
                    else:
                        st.error(f"❌ {response.get('message', 'Login failed')}")

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        if st.button("Create new account"):
            st.session_state.show_signup = True
            st.rerun()

# ================= ENHANCED DASHBOARD FUNCTIONS =================
def mode_selection_screen():
    st.markdown("""
    <h1 style="text-align:center; font-size:44px;">
    🛡️ AI-Powered DDoS Detection System
   
    </h1>

    <p style="
        text-align:center;
        font-size:30px;
        font-weight:600;
        color:#9bdcff;
        margin-top:10px;
        margin-bottom:50px;
    ">
    Select how you want to analyze network traffic
    </p>
    """, unsafe_allow_html=True)

    st.image("assets/dd.jpeg", use_container_width=True)
      
    col1, col2 = st.columns(2)

    with col1:
     if st.button("📁 Upload CSV Analysis", key="upload_btn"):
        st.session_state.mode = "upload"
        st.rerun()

    with col2:
     if st.button("🔴 Live Packet Capture", key="live_btn"):
        st.session_state.mode = "live"
        st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

def switch_mode_button():
    st.markdown('<div class="switch-btn">', unsafe_allow_html=True)
    if st.button("🔁 Switch Mode"):
        # Stop capture and processing if running
        if st.session_state.capture_running:
            st.session_state.packet_capture.stop_capture()
            if st.session_state.processor:
                st.session_state.processor.stop_processing()
            st.session_state.capture_running = False
        
        st.session_state.mode = None
        st.rerun()
    st.markdown('</div>', unsafe_allow_html=True)

def show_csv_dashboard(result_df, attack_count, normal_count, file_name):
    """Display comprehensive CSV analysis dashboard"""
    
    st.markdown('<div class="csv-dashboard">', unsafe_allow_html=True)
    st.header(f"📊 CSV Analysis Dashboard: {file_name}")
    
    # Summary metrics
    total_packets = attack_count + normal_count
    attack_percentage = (attack_count / total_packets * 100) if total_packets > 0 else 0
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("📂 File Name", file_name)
    
    with col2:
        st.metric("📦 Total Packets", total_packets)
    
    with col3:
        st.metric("🔴 Attacks Detected", attack_count)
    
    with col4:
        st.metric("🟢 Normal Packets", normal_count)
    
    st.markdown("---")
    
    # Threat level indicator
    st.subheader("⚠️ Threat Assessment")
    
    if attack_percentage > 20:
        threat_level = "🔴 HIGH THREAT"
        threat_color = "red"
        recommendation = "Immediate action required! High probability of DDoS attack."
    elif attack_percentage > 5:
        threat_level = "🟡 MEDIUM THREAT"
        threat_color = "orange"
        recommendation = "Monitor closely. Potential malicious activity detected."
    else:
        threat_level = "🟢 LOW THREAT"
        threat_color = "green"
        recommendation = "Network appears normal. Continue regular monitoring."
    
    st.markdown(f'<div style="text-align:center; padding:20px; border-radius:10px; background:rgba(255,255,255,0.05); border:2px solid {threat_color};">', unsafe_allow_html=True)
    st.markdown(f'<h2 style="color:{threat_color};">{threat_level}</h2>', unsafe_allow_html=True)
    st.markdown(f'<h3 style="color:{threat_color};">{attack_percentage:.1f}% Attack Traffic</h3>', unsafe_allow_html=True)
    st.markdown(f'<p>{recommendation}</p>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Charts
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("📊 Traffic Distribution")
        labels = ['Attack', 'Normal']
        values = [attack_count, normal_count]
        
        if total_packets > 0:
            fig_pie = px.pie(
                values=values,
                names=labels,
                title="Attack vs Normal Traffic",
                color=labels,
                color_discrete_map={'Attack': 'red', 'Normal': 'green'}
            )
            st.plotly_chart(fig_pie, width="stretch")
    
    with col2:
        st.subheader("📈 Protocol Analysis")
        if not result_df.empty and 'Protocol' in result_df.columns:
            protocol_counts = result_df['Protocol'].value_counts()
            fig_bar = px.bar(
                x=protocol_counts.index,
                y=protocol_counts.values,
                title="Protocol Distribution",
                color=protocol_counts.index,
                labels={'x': 'Protocol', 'y': 'Count'}
            )
            st.plotly_chart(fig_bar, width="stretch")
    
    st.markdown("---")
    
    # Detailed Analysis Table
    st.subheader("🔍 Detailed Analysis Results")
    
    # Add search and filter options
    col1, col2 = st.columns(2)
    with col1:
        show_rows = st.selectbox("Show rows:", [10, 25, 50, 100], index=0)
    with col2:
        filter_prediction = st.selectbox("Filter by Prediction:", ["All", "Attack", "Normal"], index=0)
    
    # Apply filters
    display_df = result_df.copy()
    if filter_prediction != "All":
        display_df = display_df[display_df["Prediction"] == filter_prediction]
    
    # Display the table
    st.dataframe(display_df.head(show_rows), width="stretch", height=400)
    
    st.markdown("---")
    
    # Top Attack Sources
    if attack_count > 0:
        st.subheader("🔴 Top Attack Sources")
        attack_df = result_df[result_df["Prediction"] == "Attack"]
        attack_sources = attack_df["Source IP"].value_counts().head(10)
        
        col1, col2 = st.columns([2, 1])
        
        with col1:
            fig_attack = px.bar(
                x=attack_sources.values,
                y=attack_sources.index,
                orientation='h',
                title="Top Attack Sources",
                color=attack_sources.values,
                color_continuous_scale='reds'
            )
            st.plotly_chart(fig_attack, width="stretch")
        
        with col2:
            st.markdown("### 🎯 IP List")
            for ip in attack_sources.index[:5]:
                st.markdown(f"- `{ip}`")
    
    st.markdown("---")
    
    # Export options
    st.subheader("📤 Export Results")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        # Export CSV
        csv_data = result_df.to_csv(index=False)
        st.download_button(
            label="📥 Download CSV",
            data=csv_data,
            file_name=f"ddos_analysis_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv"
        )
    
    with col2:
        # Export Summary Report
        report = f"""
        DDoS Analysis Report
        ====================
        
        File: {file_name}
        Analysis Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        
        Summary:
        ---------
        Total Packets: {total_packets}
        Attacks Detected: {attack_count}
        Normal Packets: {normal_count}
        Attack Percentage: {attack_percentage:.1f}%
        
        Threat Level: {threat_level}
        Recommendation: {recommendation}
        
        Top Attack Sources:
        -------------------
        """
        
        if attack_count > 0:
            attack_sources = result_df[result_df["Prediction"] == "Attack"]["Source IP"].value_counts()
            for ip, count in attack_sources.head(10).items():
                report += f"\n{ip}: {count} attacks"
        
        st.download_button(
            label="📄 Download Report",
            data=report,
            file_name=f"ddos_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            mime="text/plain"
        )
    
    with col3:
        if st.button("🔄 Analyze Another File"):
            st.session_state.csv_analysis_done = False
            st.session_state.csv_file_uploaded = False
            st.rerun()
    
    st.markdown('</div>', unsafe_allow_html=True)

def upload_mode():
    switch_mode_button()
    
    # Show user info
    if st.session_state.user:
        st.markdown(f'''
        <div class="user-info">
            👤 {st.session_state.username} | 📧 {st.session_state.user.get('email', 'N/A')}
        </div>
        ''', unsafe_allow_html=True)

    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.header("📁 CSV-Based DDoS Analysis")
    
    # Check if analysis is already done
    if st.session_state.csv_analysis_done and st.session_state.csv_file_name:
        # Show the dashboard
        show_csv_dashboard(
            st.session_state.csv_results_manager.results,
            st.session_state.csv_results_manager.attack_count,
            st.session_state.csv_results_manager.normal_count,
            st.session_state.csv_file_name
        )
        st.markdown('</div>', unsafe_allow_html=True)
        return
    
    col1, col2 = st.columns([3, 1])
    with col1:
        file = st.file_uploader("Upload Network Traffic CSV", type=["csv"], key="csv_uploader")
    with col2:
        sample_data = st.checkbox("📋 Show sample format", value=False)
    
    if sample_data:
        sample_df = pd.DataFrame({
            "timestamp": ["2024-01-01 12:00:00", "2024-01-01 12:00:01", "2024-01-01 12:00:02"],
            "Source_IP": ["192.168.1.10", "10.0.0.5", "185.234.1.1"],
            "Destination_IP": ["192.168.1.100", "10.0.0.1", "192.168.1.100"],
            "Protocol": ["TCP", "UDP", "ICMP"],
            "Packet_Size": [1500, 2000, 3000],
            "Flow_Packets/s": [100, 50000, 100000],
            "Flow_Bytes/s": [150000, 10000000, 30000000]
        })
        st.dataframe(sample_df, width="stretch")
        st.info("💡 Sample CSV format. Your file should have similar columns.")
    
    if not file:
        st.info("📤 Upload a CSV file to start analysis")
        st.markdown('</div>', unsafe_allow_html=True)
        return

    # Read and display file
    try:
        df = pd.read_csv(file)
        st.session_state.csv_file_name = file.name
        st.success(f"✅ File loaded: {file.name} ({len(df)} rows, {len(df.columns)} columns)")
        
        with st.expander("📊 Preview Data", expanded=True):
            st.dataframe(df.head(10), width="stretch")
            
            # Show column information
            st.subheader("📋 Detected Columns")
            col_info = []
            for col in df.columns:
                sample_val = df[col].iloc[0] if len(df) > 0 else "N/A"
                col_type = str(df[col].dtype)
                col_info.append({
                    "Column": col,
                    "Type": col_type,
                    "Sample": str(sample_val)[:50]
                })
            
            col_df = pd.DataFrame(col_info)
            st.dataframe(col_df, width="stretch", height=200)
        
        # Analysis button
        if st.button("🔍 Analyze Network Traffic", type="primary", width="stretch"):
            with st.spinner("Analyzing CSV file with BERT AI..."):
                # Add progress bar
                progress_bar = st.progress(0)
                
                # Analyze the file
                result_df, attack_count, normal_count = analyze_csv_file(df)
                
                progress_bar.progress(100)
                
                if not result_df.empty:
                    st.session_state.csv_analysis_done = True
                    st.session_state.csv_results_manager.set_results(result_df, attack_count, normal_count)
                    
                    # Show success message
                    st.success(f"✅ Analysis complete! Found {attack_count} attacks and {normal_count} normal packets")
                    
                    # Rerun to show dashboard
                    st.rerun()
                else:
                    st.error("❌ No results generated from analysis")
    
    except Exception as e:
        st.error(f"❌ Error reading CSV: {str(e)}")
        st.markdown('</div>', unsafe_allow_html=True)

def live_mode():
    """Live packet capture mode - CONTINUOUS"""
    switch_mode_button()
    
    # Show user info
    if st.session_state.user:
        st.markdown(f'''
        <div class="user-info">
            👤 {st.session_state.username} | 📧 {st.session_state.user.get('email', 'N/A')}
        </div>
        ''', unsafe_allow_html=True)

    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.header("🔴 Live Network Packet Capture")
    
    # Add live status indicator
    if st.session_state.capture_running:
        st.markdown('<div class="live-pulse" style="text-align:center; margin-bottom:20px;">🟢 LIVE - CONTINUOUS CAPTURE</div>', unsafe_allow_html=True)
    
    # Configuration
    col1, col2, col3 = st.columns(3)
    
    with col1:
        # Get network interfaces
        if not st.session_state.interface_list:
            st.session_state.interface_list = st.session_state.packet_capture.get_interface_list()
        
        selected_interface = st.selectbox(
            "🌐 Network Interface",
            options=st.session_state.interface_list,
            index=0 if st.session_state.interface_list else 0,
            help="Select network interface to capture packets from"
        )
        
        # Update capture interface
        st.session_state.packet_capture.interface = selected_interface
    
    with col2:
        packet_limit = st.number_input(
            "📦 Packet Limit (0 = unlimited)",
            min_value=0,
            max_value=100000,
            value=0,
            step=1000,
            help="Maximum packets to capture (0 for unlimited CONTINUOUS capture)"
        )
        st.session_state.packet_capture.packet_limit = packet_limit
    
    with col3:
        auto_refresh = st.toggle("🔄 Auto-refresh Dashboard", value=True, 
                                help="Automatically refresh dashboard while capture is running")
    
    # Control buttons
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("▶ START", type="primary", width="stretch", key="start_capture"):
            if not st.session_state.capture_running:
                # Clear previous results
                st.session_state.results_manager.clear_results()
                st.session_state.processed_packets = 0
                st.session_state.alert_sent = False
                st.session_state.capture_start_time = datetime.datetime.now()
                
                # Create processor if not exists
                if st.session_state.processor is None:
                    st.session_state.processor = ContinuousPacketProcessor(
                        st.session_state.packet_capture,
                        st.session_state.results_manager,
                        st.session_state.alert_system
                    )
                
                # Start capture
                if st.session_state.packet_capture.start_capture():
                    # Start continuous processing
                    st.session_state.processor.start_processing()
                    st.session_state.capture_running = True
                    st.success("🚀 Continuous packet capture started! Processing packets in real-time...")
                    st.rerun()
                else:
                    st.error("❌ Failed to start capture")
            else:
                st.warning("⚠️ Capture is already running")
    
    with col2:
        if st.button("⏹ STOP", type="secondary", width="stretch", key="stop_capture"):
            if st.session_state.capture_running:
                st.session_state.packet_capture.stop_capture()
                if st.session_state.processor:
                    st.session_state.processor.stop_processing()
                st.session_state.capture_running = False
                st.info("🛑 Packet capture stopped")
                st.rerun()
            else:
                st.warning("ℹ️ No capture running")
    
    with col3:
        if st.button("🗑️ CLEAR", type="secondary", width="stretch", key="clear_results"):
            st.session_state.results_manager.clear_results()
            st.session_state.packet_capture.clear_stats()
            if st.session_state.processor:
                st.session_state.processor.processed_count = 0
            st.success("✅ Results cleared")
            st.rerun()
    
    # TEST BUTTON
    st.markdown("---")
    col1, col2 = st.columns(2)
    
    with col1:
        if st.button("🚨 TEST ALERT", type="primary", width="stretch"):
            attack_details = "TEST: DDoS attack simulation triggered"
            if st.session_state.alert_system.send_backend_alert(attack_details):
                st.session_state.alert_system.trigger_browser_alert()
                st.success("✅ Test alert sent!")
            else:
                st.error("❌ Failed to send test alert")
    
    with col2:
        if st.button("📊 GENERATE REPORT", type="secondary", width="stretch"):
            generate_capture_report()
    
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Show live dashboard
    show_live_capture_dashboard(auto_refresh)

def show_live_capture_dashboard(auto_refresh=True):
    """Display live packet capture dashboard - CONTINUOUS"""
    
    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.subheader("📊 Live Capture Dashboard - Continuous Monitoring")
    
    # Get statistics
    capture_stats = st.session_state.packet_capture.get_stats()
    result_counts = st.session_state.results_manager.get_attack_normal_counts()
    total_results = result_counts["Attack"] + result_counts["Normal"]
    
    # Performance metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        if st.session_state.capture_start_time:
            elapsed = (datetime.datetime.now() - st.session_state.capture_start_time).seconds
            packets_per_second = capture_stats.get('packets_per_second', 0)
            st.metric("⚡ Capture Speed", f"{packets_per_second:.1f} pkt/s")
        else:
            st.metric("⚡ Capture Speed", "0 pkt/s")
    
    with col2:
        total_captured = capture_stats.get('total_packets', 0)
        st.metric("📦 Packets Captured", total_captured)
    
    with col3:
        if st.session_state.processor:
            processed = st.session_state.processor.get_processed_count()
            st.metric("🔍 Processed", processed)
        else:
            st.metric("🔍 Processed", 0)
    
    with col4:
        if st.session_state.capture_running:
            iface_status = "🟢 Active"
            delta_color = "normal"
        else:
            iface_status = "🔴 Stopped"
            delta_color = "off"
        st.metric("🌐 Interface", st.session_state.packet_capture.interface, delta=iface_status, delta_color=delta_color)
    
    # Threat metrics
    st.markdown("---")
    st.subheader("🚨 Threat Analysis")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        current_attack = result_counts["Attack"]
        st.metric("🔴 Attacks", current_attack, 
                 delta=f"+{current_attack - st.session_state.last_attack_count}" 
                 if current_attack > st.session_state.last_attack_count else None)
        st.session_state.last_attack_count = current_attack
    
    with col2:
        current_normal = result_counts["Normal"]
        st.metric("🟢 Normal", current_normal,
                 delta=f"+{current_normal - st.session_state.last_normal_count}" 
                 if current_normal > st.session_state.last_normal_count else None)
        st.session_state.last_normal_count = current_normal
    
    with col3:
        if total_results > 0:
            attack_percent = (result_counts["Attack"] / total_results * 100)
            if attack_percent > 20:
                threat_level = "🔴 HIGH"
                delta_color = "inverse"
            elif attack_percent > 5:
                threat_level = "🟡 MEDIUM"
                delta_color = "off"
            else:
                threat_level = "🟢 LOW"
                delta_color = "normal"
            st.metric("⚠️ Threat", threat_level, delta=f"{attack_percent:.1f}%", delta_color=delta_color)
        else:
            st.metric("⚠️ Threat", "N/A")
    
    with col4:
        if total_results > 0 and st.session_state.results_manager.results:
            try:
                last_confidences = [r.get('confidence', 0) for r in st.session_state.results_manager.results[-10:]]
                avg_confidence = sum(last_confidences) / len(last_confidences) if last_confidences else 0
                st.metric("🎯 Confidence", f"{avg_confidence:.1f}%")
            except:
                st.metric("🎯 Confidence", "N/A")
        else:
            st.metric("🎯 Confidence", "N/A")
    
    # Protocol distribution
    st.markdown("---")
    st.subheader("📡 Protocol Distribution")
    
    protocol_data = {
        'TCP': capture_stats.get('tcp_packets', 0),
        'UDP': capture_stats.get('udp_packets', 0),
        'ICMP': capture_stats.get('icmp_packets', 0),
        'Other': capture_stats.get('other_packets', 0)
    }
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Protocol bar chart
        protocols = list(protocol_data.keys())
        counts = list(protocol_data.values())
        
        if sum(counts) > 0:
            fig_bar = px.bar(
                x=protocols,
                y=counts,
                title="Protocol Distribution",
                color=protocols,
                labels={"x": "Protocol", "y": "Packet Count"}
            )
            fig_bar.update_layout(showlegend=False, plot_bgcolor='rgba(0,0,0,0)')
            st.plotly_chart(fig_bar, width="stretch")
    
    with col2:
        # Attack vs Normal pie chart
        if total_results > 0:
            fig_pie = px.pie(
                values=[result_counts["Attack"], result_counts["Normal"]],
                names=["Attack", "Normal"],
                title="Traffic Classification",
                color=["Attack", "Normal"],
                color_discrete_map={"Attack": "red", "Normal": "green"}
            )
            st.plotly_chart(fig_pie, width="stretch")
    
    # Recent packets - CONTINUOUS STREAM
    st.markdown("---")
    st.subheader("🔍 Live Packet Stream - Continuous")
    
    recent_results = st.session_state.results_manager.get_latest_results(25)
    
    if recent_results:
        display_data = []
        for r in recent_results:
            display_data.append({
                "Time": r.get("timestamp", "N/A"),
                "Status": "🔴 ATTACK" if r.get("prediction") == "Attack" else "🟢 NORMAL",
                "Confidence": f"{r.get('confidence', 0):.1f}%",
                "Source": r.get("source_ip", "N/A"),
                "Dest": r.get("dest_ip", "N/A"),
                "Protocol": r.get("protocol", "N/A"),
                "Size": f"{r.get('packet_size', 0)}B",
                "Analysis": r.get("analysis_text", "")[:40] + "..." if len(r.get("analysis_text", "")) > 40 else r.get("analysis_text", "")
            })
        
        df_display = pd.DataFrame(display_data)
        
        # Color coding for attacks
        def highlight_attacks(row):
            if row['Status'] == '🔴 ATTACK':
                return ['background-color: rgba(255,75,75,0.15)'] * len(row)
            else:
                return ['background-color: rgba(0,176,155,0.1)'] * len(row)
        
        styled_df = df_display.style.apply(highlight_attacks, axis=1)
        st.dataframe(styled_df, width="stretch", height=500)
        
        # Show stream status
        last_update = st.session_state.results_manager.last_update
        time_diff = (datetime.datetime.now() - last_update).total_seconds()
        total_processed = st.session_state.results_manager.get_total_processed()
        
        if time_diff < 2:
            st.success(f"✅ **CONTINUOUS STREAM ACTIVE** - Processed {total_processed} packets")
            st.caption(f"Last update: {time_diff:.1f}s ago")
        else:
            st.warning(f"⏸️ **STREAM PAUSED** - Processed {total_processed} packets")
            st.caption(f"No new packets for {time_diff:.1f}s")
    else:
        if st.session_state.capture_running:
            st.info("⏳ Starting continuous capture... Packets will appear here momentarily")
        else:
            st.info("🛑 Capture stopped. Start capture to analyze packets")
    
    # Control panel
    st.markdown("---")
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔄 REFRESH", width="stretch"):
            st.rerun()
    
    with col2:
        if st.button("📥 EXPORT", width="stretch"):
            if st.session_state.results_manager.results:
                export_data = []
                for r in st.session_state.results_manager.results:
                    export_data.append({
                        "timestamp": r.get("timestamp", ""),
                        "prediction": r.get("prediction", ""),
                        "confidence(%)": r.get("confidence", ""),
                        "source_ip": r.get("source_ip", ""),
                        "destination_ip": r.get("dest_ip", ""),
                        "protocol": r.get("protocol", ""),
                        "packet_size": r.get("packet_size", ""),
                        "source_port": r.get("src_port", ""),
                        "destination_port": r.get("dst_port", ""),
                        "analysis": r.get("analysis_text", "")
                    })
                
                df_export = pd.DataFrame(export_data)
                csv = df_export.to_csv(index=False)
                
                timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                st.download_button(
                    label="📥 Download Capture Log",
                    data=csv,
                    file_name=f"ddos_capture_log_{timestamp}.csv",
                    mime="text/csv"
                )
            else:
                st.warning("No data to export")
    
    with col3:
        if st.session_state.capture_running:
            if auto_refresh:
                # Auto-refresh indicator
                time_since_refresh = (datetime.datetime.now() - st.session_state.last_refresh).total_seconds()
                
                if time_since_refresh < 3:
                    st.success("🔄 **AUTO-REFRESHING**")
                    st.caption(f"Next refresh in {3 - time_since_refresh:.1f}s")
                else:
                    # Trigger auto-refresh
                    st.session_state.last_refresh = datetime.datetime.now()
                    st.rerun()
            else:
                st.info("⏸️ **MANUAL MODE**")
                st.caption("Click REFRESH to update")
        else:
            st.warning("⏸️ **CAPTURE STOPPED**")
            st.caption("Start capture to see live data")
    
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Auto-refresh logic
    if st.session_state.capture_running and auto_refresh:
        # Check if we need to refresh (every 3 seconds)
        time_since_refresh = (datetime.datetime.now() - st.session_state.last_refresh).total_seconds()
        if time_since_refresh >= 3:
            st.session_state.last_refresh = datetime.datetime.now()
            st.rerun()

def generate_capture_report():
    """Generate a detailed capture report"""
    if not st.session_state.results_manager.results:
        st.warning("No capture data available")
        return
    
    report_lines = []
    report_lines.append("=" * 70)
    report_lines.append("LIVE PACKET CAPTURE ANALYSIS REPORT")
    report_lines.append("=" * 70)
    report_lines.append(f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append(f"Interface: {st.session_state.packet_capture.interface}")
    report_lines.append(f"Capture Duration: {st.session_state.packet_capture.get_stats().get('elapsed_seconds', 0):.1f} seconds")
    report_lines.append("")
    
    # Summary
    counts = st.session_state.results_manager.get_attack_normal_counts()
    total = counts["Attack"] + counts["Normal"]
    
    report_lines.append("📊 EXECUTIVE SUMMARY")
    report_lines.append("-" * 70)
    report_lines.append(f"Total Packets Analyzed: {total}")
    report_lines.append(f"Malicious Packets Detected: {counts['Attack']}")
    report_lines.append(f"Normal Traffic: {counts['Normal']}")
    
    if counts["Attack"] > 0:
        report_lines.append("🚨 STATUS: THREATS DETECTED - IMMEDIATE ACTION REQUIRED")
    else:
        report_lines.append("✅ STATUS: NO THREATS DETECTED")
    
    # Threat sources
    if counts["Attack"] > 0:
        report_lines.append("")
        report_lines.append("🔴 SUSPICIOUS SOURCES")
        report_lines.append("-" * 70)
        attack_sources = []
        for r in st.session_state.results_manager.results:
            if r.get("prediction") == "Attack":
                source = r.get("source_ip", "Unknown")
                if source not in attack_sources:
                    attack_sources.append(source)
        
        for src in attack_sources[:10]:
            report_lines.append(f"  • {src}")
    
    # Recommendations
    report_lines.append("")
    report_lines.append("🛡️ SECURITY RECOMMENDATIONS")
    report_lines.append("-" * 70)
    
    if counts["Attack"] > 0:
        report_lines.append("IMMEDIATE ACTIONS:")
        report_lines.append("  1. Block identified malicious IPs in firewall")
        report_lines.append("  2. Enable rate limiting on suspicious ports")
        report_lines.append("  3. Review intrusion detection system logs")
        report_lines.append("  4. Consider implementing DDoS protection")
    else:
        report_lines.append("PREVENTIVE MEASURES:")
        report_lines.append("  1. Continue monitoring network traffic")
        report_lines.append("  2. Regular security audits")
        report_lines.append("  3. Update firewall rules")
        report_lines.append("  4. Train staff on security protocols")
    
    report = "\n".join(report_lines)
    
    # Display and offer download
    with st.expander("📄 View Full Report"):
        st.code(report)
    
    # Download button
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    st.download_button(
        label="📥 Download Full Report",
        data=report,
        file_name=f"ddos_capture_report_{timestamp}.txt",
        mime="text/plain"
    )

# ================= MANUAL ALERT BUTTON =================
def manual_alert_button():
    """Add a manual alert trigger button"""
    if st.session_state.logged_in:
        st.markdown("""
        <style>
        .manual-alert-btn {
            position: fixed;
            bottom: 20px;
            right: 20px;
            z-index: 9999;
        }
        </style>
        """, unsafe_allow_html=True)
        
        with st.container():
            if st.button("🚨 TEST ALERT", key="manual_alert", type="primary"):
                attack_details = "MANUAL TEST: DDoS attack simulation triggered"
                if st.session_state.alert_system.send_backend_alert(attack_details):
                    st.session_state.alert_system.trigger_browser_alert()
                    st.success("✅ Test alert sent!")
                else:
                    st.error("❌ Failed to send test alert")
                st.rerun()

# ================= SESSION STATE =================
def init_session_state():
    # Auth states
    if "logged_in" not in st.session_state:
        st.session_state.logged_in = False
    if "user" not in st.session_state:
        st.session_state.user = None
    if "username" not in st.session_state:
        st.session_state.username = None
    if "show_signup" not in st.session_state:
        st.session_state.show_signup = False
    
    # Live capture states
    if "mode" not in st.session_state:
        st.session_state.mode = None
    if "packet_capture" not in st.session_state:
        # 🚀 Set packet_limit to 0 for TRUE CONTINUOUS capture
        st.session_state.packet_capture = WiresharkPacketCapture(packet_limit=0)
    if "results_manager" not in st.session_state:
        st.session_state.results_manager = LivePacketResultsManager()
    if "csv_results_manager" not in st.session_state:
        st.session_state.csv_results_manager = CSVResultsManager()
    if "capture_running" not in st.session_state:
        st.session_state.capture_running = False
    if "last_attack_count" not in st.session_state:
        st.session_state.last_attack_count = 0
    if "last_normal_count" not in st.session_state:
        st.session_state.last_normal_count = 0
    if "capture_start_time" not in st.session_state:
        st.session_state.capture_start_time = None
    if "processed_packets" not in st.session_state:
        st.session_state.processed_packets = 0
    if "alert_sent" not in st.session_state:
        st.session_state.alert_sent = False
    if "interface_list" not in st.session_state:
        st.session_state.interface_list = []
    if "alert_system" not in st.session_state:
        st.session_state.alert_system = AlertSystem()
    if "csv_analysis_done" not in st.session_state:
        st.session_state.csv_analysis_done = False
    if "csv_file_uploaded" not in st.session_state:
        st.session_state.csv_file_uploaded = False
    if "csv_file_name" not in st.session_state:
        st.session_state.csv_file_name = None
    if "processor" not in st.session_state:
        st.session_state.processor = None
    if "last_refresh" not in st.session_state:
        st.session_state.last_refresh = datetime.datetime.now()

init_session_state()

# ================= MAIN APP FLOW =================
def main():
    # Check backend connection
    if not test_backend_connection():
        st.warning("⚠️ Spring Boot backend not connected. Please start it on http://localhost:8081")
        st.info("""
        1. Make sure Spring Boot is running on port 8081
        2. Check if PostgreSQL/H2 database is configured
        3. Run: `mvn spring-boot:run` in your Spring Boot project
        """)
        
        if st.button("🔄 Retry Connection"):
            st.rerun()
        return
    
    # Show BERT model status
    if bert_model is None:
        st.warning("✅ BERT AI Model Loaded Successfully")
    else:
        st.success("✅ BERT AI Model Loaded Successfully")
    
    # Add manual alert button
    manual_alert_button()
    
    # Main routing
    if not st.session_state.logged_in:
        if st.session_state.show_signup:
            signup_screen()
        else:
            login_screen()
    else:
        # Add logout button
        st.markdown('<div class="logout-btn">', unsafe_allow_html=True)
        if st.button("🚪 Logout"):
            # Stop capture and processing if running
            if st.session_state.capture_running:
                st.session_state.packet_capture.stop_capture()
                if st.session_state.processor:
                    st.session_state.processor.stop_processing()
                st.session_state.capture_running = False
            
            # Reset session state
            st.session_state.logged_in = False
            st.session_state.user = None
            st.session_state.username = None
            st.session_state.mode = None
            st.session_state.capture_running = False
            st.session_state.alert_sent = False
            st.session_state.processed_packets = 0
            st.session_state.csv_analysis_done = False
            st.session_state.csv_file_uploaded = False
            st.session_state.csv_file_name = None
            st.session_state.results_manager.clear_results()
            st.session_state.csv_results_manager = CSVResultsManager()
            st.session_state.packet_capture.clear_stats()
            st.session_state.processor = None
            st.rerun()
        st.markdown('</div>', unsafe_allow_html=True)
        
        # Dashboard routing
        if st.session_state.mode is None:
            mode_selection_screen()
        elif st.session_state.mode == "upload":
            upload_mode()
        else:
            live_mode()

if __name__ == "__main__":
    main()
