"""
Real-Time Intrusion Detection System
Live packet capture and prediction using trained ML models
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP
from scapy.layers.inet import IP
import pandas as pd
import numpy as np
import threading
import queue
import time
from collections import defaultdict, deque
import joblib
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

class PacketProcessor:
    """
    Process raw network packets and extract features
    """
    
    def __init__(self):
        self.flow_buffer = defaultdict(lambda: {
            'packets': deque(maxlen=100),
            'bytes_fwd': 0,
            'bytes_bwd': 0,
            'packets_fwd': 0,
            'packets_bwd': 0,
            'first_timestamp': None,
            'last_timestamp': None,
            'protocols': set(),
            'src_port': None,
            'dst_port': None,
        })
    
    def extract_packet_info(self, packet):
        """Extract basic information from packet"""
        
        info = {
            'timestamp': time.time(),
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
            'protocol': None,
            'length': len(packet),
            'flags': {},
        }
        
        # IP layer
        if IP in packet:
            ip = packet[IP]
            info['src_ip'] = ip.src
            info['dst_ip'] = ip.dst
            
            # Protocol
            if ip.proto == 6:
                info['protocol'] = 'TCP'
            elif ip.proto == 17:
                info['protocol'] = 'UDP'
            elif ip.proto == 1:
                info['protocol'] = 'ICMP'
            else:
                info['protocol'] = f'OTHER({ip.proto})'
            
            # TCP/UDP ports
            if TCP in packet:
                tcp = packet[TCP]
                info['src_port'] = tcp.sport
                info['dst_port'] = tcp.dport
                
                # Extract TCP flags
                info['flags'] = {
                    'SYN': tcp.flags.S,
                    'FIN': tcp.flags.F,
                    'RST': tcp.flags.R,
                    'PSH': tcp.flags.P,
                    'ACK': tcp.flags.A,
                    'URG': tcp.flags.U,
                }
            
            elif UDP in packet:
                udp = packet[UDP]
                info['src_port'] = udp.sport
                info['dst_port'] = udp.dport
        
        return info
    
    def update_flow(self, packet_info):
        """Update flow statistics with new packet"""
        
        if not packet_info['src_ip'] or not packet_info['dst_ip']:
            return None
        
        flow_id = f"{packet_info['src_ip']}:{packet_info['src_port']}-{packet_info['dst_ip']}:{packet_info['dst_port']}"
        flow = self.flow_buffer[flow_id]
        
        # Update flow info
        flow['packets'].append(packet_info)
        flow['src_port'] = packet_info['src_port']
        flow['dst_port'] = packet_info['dst_port']
        
        if flow['first_timestamp'] is None:
            flow['first_timestamp'] = packet_info['timestamp']
        
        flow['last_timestamp'] = packet_info['timestamp']
        flow['protocols'].add(packet_info['protocol'])
        
        # Count bytes and packets
        if len(flow['packets']) > 1:
            prev_info = flow['packets'][-2]
            # Simple heuristic: assume alternating directions
            if len(flow['packets']) % 2 == 0:
                flow['bytes_bwd'] += packet_info['length']
                flow['packets_bwd'] += 1
            else:
                flow['bytes_fwd'] += packet_info['length']
                flow['packets_fwd'] += 1
        else:
            flow['bytes_fwd'] += packet_info['length']
            flow['packets_fwd'] += 1
        
        return flow_id
    
    def extract_flow_features(self, flow_id):
        """Extract statistical features from flow"""
        
        flow = self.flow_buffer[flow_id]
        
        if not flow['packets']:
            return None
        
        duration = (flow['last_timestamp'] - flow['first_timestamp']) if \
                   (flow['last_timestamp'] - flow['first_timestamp']) > 0 else 0.001
        
        total_packets = flow['packets_fwd'] + flow['packets_bwd']
        total_bytes = flow['bytes_fwd'] + flow['bytes_bwd']
        
        # Create feature vector (matching CICIDS2017 format)
        features = {
            'flow_id': flow_id,
            'duration': duration,
            'protocol': self._protocol_to_num(list(flow['protocols'])[0]) if flow['protocols'] else 0,
            'src_port': flow['src_port'] or 0,
            'dst_port': flow['dst_port'] or 0,
            'total_packets': total_packets,
            'packets_fwd': flow['packets_fwd'],
            'packets_bwd': flow['packets_bwd'],
            'total_bytes': total_bytes,
            'bytes_fwd': flow['bytes_fwd'],
            'bytes_bwd': flow['bytes_bwd'],
            'bytes_per_packet_fwd': flow['bytes_fwd'] / flow['packets_fwd'] if flow['packets_fwd'] > 0 else 0,
            'bytes_per_packet_bwd': flow['bytes_bwd'] / flow['packets_bwd'] if flow['packets_bwd'] > 0 else 0,
            'byte_rate': total_bytes / duration if duration > 0 else 0,
            'packet_rate': total_packets / duration if duration > 0 else 0,
            'syn_count': sum(1 for p in flow['packets'] if p.get('flags', {}).get('SYN', False)),
            'fin_count': sum(1 for p in flow['packets'] if p.get('flags', {}).get('FIN', False)),
            'rst_count': sum(1 for p in flow['packets'] if p.get('flags', {}).get('RST', False)),
        }
        
        return features
    
    def _protocol_to_num(self, protocol):
        """Convert protocol name to number"""
        mapping = {'TCP': 6, 'UDP': 17, 'ICMP': 1}
        return mapping.get(protocol, 0)
    
    def get_old_flows(self, timeout=30):
        """Get flows that haven't been updated recently (for periodic prediction)"""
        
        current_time = time.time()
        old_flows = []
        
        for flow_id, flow in self.flow_buffer.items():
            if flow['last_timestamp'] and (current_time - flow['last_timestamp']) > timeout:
                features = self.extract_flow_features(flow_id)
                if features:
                    old_flows.append((flow_id, features))
        
        return old_flows


class RealTimeIDS:
    """
    Real-time Intrusion Detection System
    Integrates packet capture with ML model inference
    """
    
    def __init__(self, model_type='random_forest', preprocessor_path=None):
        """
        Args:
            model_type: 'random_forest' or 'autoencoder'
            preprocessor_path: Path to saved preprocessor
        """
        
        self.model_type = model_type
        self.model = None
        self.preprocessor = None
        self.feature_columns = None
        self.packet_processor = PacketProcessor()
        
        self.detection_queue = queue.Queue()
        self.running = False
        self.stats = {
            'packets_processed': 0,
            'flows_analyzed': 0,
            'attacks_detected': 0,
            'detections': deque(maxlen=100)  # Last 100 detections
        }
        
        self._load_models(preprocessor_path)
    
    def _load_models(self, preprocessor_path):
        """Load trained models and preprocessor"""
        
        print("🔧 Loading models...")
        
        try:
            # Load preprocessor
            if preprocessor_path:
                data = joblib.load(preprocessor_path)
                self.preprocessor = data['scaler']
                self.feature_columns = data['feature_columns']
            
            # Load model
            if self.model_type == 'random_forest':
                self.model = joblib.load('./models/random_forest_ids.pkl')
                print("✅ Random Forest model loaded")
            elif self.model_type == 'autoencoder':
                import tensorflow as tf
                self.model = tf.keras.models.load_model('./models/autoencoder_ids.h5')
                config = joblib.load('./models/autoencoder_ids_config.pkl')
                self.anomaly_threshold = config['threshold']
                print("✅ Autoencoder model loaded")
        
        except Exception as e:
            print(f"⚠️  Warning: Could not load models: {e}")
            print("   Creating demo mode - no actual detection")
    
    def prepare_features(self, flow_features):
        """Prepare features for prediction"""
        
        if self.preprocessor is None:
            return None
        
        # Create feature vector matching training format
        feature_dict = {col: flow_features.get(col, 0) for col in self.feature_columns}
        X = pd.DataFrame([feature_dict])
        
        # Scale features
        X_scaled = self.preprocessor.transform(X)
        
        return X_scaled[0]
    
    def predict_flow(self, flow_features):
        """Predict if flow is malicious"""
        
        if self.model is None:
            # Demo mode
            return np.random.choice([0, 1], p=[0.95, 0.05]), np.random.random()
        
        try:
            features = self.prepare_features(flow_features)
            
            if features is None:
                return None, None
            
            if self.model_type == 'random_forest':
                prediction = self.model.predict([features])[0]
                probability = self.model.predict_proba([features])[0][1]
            
            elif self.model_type == 'autoencoder':
                import tensorflow as tf
                reconstruction = self.model.predict(np.array([features]), verbose=0)
                error = np.mean((features - reconstruction[0]) ** 2)
                prediction = 1 if error > self.anomaly_threshold else 0
                probability = min(error / self.anomaly_threshold, 1.0)
            
            return prediction, probability
        
        except Exception as e:
            print(f"Error during prediction: {e}")
            return None, None
    
    def packet_callback(self, packet):
        """Callback function for packet sniffing"""
        
        self.stats['packets_processed'] += 1
        
        # Extract info
        packet_info = self.packet_processor.extract_packet_info(packet)
        
        if not packet_info['src_ip']:
            return
        
        # Update flow
        flow_id = self.packet_processor.update_flow(packet_info)
        
        # Periodic analysis (every 10 packets)
        if self.stats['packets_processed'] % 10 == 0:
            self._analyze_flows()
    
    def _analyze_flows(self):
        """Analyze flows and make predictions"""
        
        # Get old flows
        old_flows = self.packet_processor.get_old_flows(timeout=5)
        
        for flow_id, flow_features in old_flows:
            self.stats['flows_analyzed'] += 1
            
            # Make prediction
            prediction, probability = self.predict_flow(flow_features)
            
            if prediction is None:
                continue
            
            # Log detection
            detection = {
                'timestamp': datetime.now(),
                'flow_id': flow_id,
                'src_ip': flow_features['src_ip'],
                'dst_ip': flow_features['dst_ip'],
                'src_port': flow_features['src_port'],
                'dst_port': flow_features['dst_port'],
                'prediction': 'ATTACK' if prediction == 1 else 'BENIGN',
                'confidence': float(probability),
                'protocol': flow_features['protocol'],
                'duration': flow_features['duration'],
                'total_packets': flow_features['total_packets'],
                'total_bytes': flow_features['total_bytes'],
            }
            
            self.stats['detections'].append(detection)
            
            if prediction == 1:
                self.stats['attacks_detected'] += 1
                self._log_alert(detection)
    
    def _log_alert(self, detection):
        """Log security alert"""
        
        print("\n" + "=" * 80)
        print("🚨 INTRUSION DETECTED! 🚨")
        print("=" * 80)
        print(f"Timestamp:  {detection['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Source:     {detection['src_ip']}:{detection['src_port']}")
        print(f"Destination: {detection['dst_ip']}:{detection['dst_port']}")
        print(f"Protocol:   {detection['protocol']}")
        print(f"Confidence: {detection['confidence']:.2%}")
        print(f"Duration:   {detection['duration']:.2f}s")
        print(f"Packets:    {detection['total_packets']}")
        print(f"Bytes:      {detection['total_bytes']}")
        print("=" * 80 + "\n")
        
        # Could integrate with logging system, SIEM, etc.
    
    def start_sniffing(self, interface=None, packet_count=0, timeout=60):
        """
        Start real-time packet sniffing and detection
        
        Args:
            interface: Network interface to sniff on
            packet_count: Number of packets to capture (0 = infinite)
            timeout: Timeout in seconds
        """
        
        print("\n" + "=" * 60)
        print("🛡️  Real-Time IDS Started")
        print("=" * 60)
        print(f"Interface: {interface or 'All'}")
        print(f"Model: {self.model_type}")
        print(f"Timeout: {timeout}s")
        print("-" * 60 + "\n")
        
        self.running = True
        start_time = time.time()
        
        try:
            sniff(
                iface=interface,
                prn=self.packet_callback,
                store=False,
                timeout=timeout,
                stop_filter=lambda x: time.time() - start_time > timeout
            )
        
        except Exception as e:
            print(f"Error during sniffing: {e}")
        
        finally:
            self.running = False
            self.print_statistics()
    
    def print_statistics(self):
        """Print detection statistics"""
        
        print("\n" + "=" * 60)
        print("📊 Detection Statistics")
        print("=" * 60)
        print(f"Total packets processed: {self.stats['packets_processed']}")
        print(f"Total flows analyzed: {self.stats['flows_analyzed']}")
        print(f"Attacks detected: {self.stats['attacks_detected']}")
        
        if self.stats['flows_analyzed'] > 0:
            attack_rate = self.stats['attacks_detected'] / self.stats['flows_analyzed'] * 100
            print(f"Attack detection rate: {attack_rate:.2f}%")
        
        print(f"\nRecent detections (last {len(self.stats['detections'])}):")
        for detection in list(self.stats['detections'])[-5:]:
            print(f"  [{detection['timestamp'].strftime('%H:%M:%S')}] {detection['src_ip']} → {detection['dst_ip']} "
                  f"({detection['prediction']}, {detection['confidence']:.2%})")
        
        print("=" * 60)
    
    def save_detections(self, filepath='./detections.csv'):
        """Save all detections to CSV"""
        
        if not self.stats['detections']:
            print("No detections to save")
            return
        
        df = pd.DataFrame(list(self.stats['detections']))
        df.to_csv(filepath, index=False)
        print(f"💾 Detections saved to {filepath}")


def demo_real_time_ids():
    """
    Demonstration of real-time IDS without actual model files
    Shows the detection pipeline in action
    """
    
    print("\n" + "=" * 70)
    print("REAL-TIME IDS DEMONSTRATION")
    print("=" * 70)
    
    # Create IDS instance (demo mode)
    ids = RealTimeIDS(model_type='random_forest')
    
    print("\n📡 Simulating packet stream...")
    
    # Simulate packets
    packet_processor = ids.packet_processor
    
    # Benign traffic
    for i in range(20):
        packet_info = {
            'timestamp': time.time(),
            'src_ip': '192.168.1.100',
            'dst_ip': '8.8.8.8',
            'src_port': 45678 + i,
            'dst_port': 443,
            'protocol': 'TCP',
            'length': np.random.randint(100, 1500),
            'flags': {'SYN': i == 0, 'ACK': i > 0, 'FIN': False, 'RST': False, 'PSH': False, 'URG': False}
        }
        packet_processor.update_flow(packet_info)
    
    # Suspicious traffic (high packet rate)
    for i in range(100):
        packet_info = {
            'timestamp': time.time() + 0.001 * i,
            'src_ip': '203.0.113.50',  # Suspicious external IP
            'dst_ip': '192.168.1.1',
            'src_port': 12345,
            'dst_port': 80,
            'protocol': 'TCP',
            'length': 64,  # Small packets
            'flags': {'SYN': True, 'ACK': False, 'FIN': False, 'RST': False, 'PSH': False, 'URG': False}
        }
        packet_processor.update_flow(packet_info)
    
    print("✅ Simulation complete!")
    
    # Get and display flows
    flows = list(packet_processor.flow_buffer.items())
    
    print(f"\n📊 Detected {len(flows)} flows:")
    for flow_id, flow_data in flows[:3]:
        features = packet_processor.extract_flow_features(flow_id)
        if features:
            print(f"\n  Flow: {flow_id}")
            print(f"    Duration: {features['duration']:.3f}s")
            print(f"    Packets: {features['total_packets']}")
            print(f"    Bytes: {features['total_bytes']}")
            print(f"    Rate: {features['packet_rate']:.2f} pkt/s")


if __name__ == "__main__":
    demo_real_time_ids()
    
    # For actual deployment, use:
    # ids = RealTimeIDS(model_type='random_forest', preprocessor_path='./models/preprocessor.pkl')
    # ids.start_sniffing(interface='eth0', timeout=300)
    # ids.save_detections()
