"""
Feature Engineering Module for IDS
Extracts statistical and protocol-based features from network traffic
"""

import pandas as pd
import numpy as np
from collections import defaultdict
import time

class NetworkFeatureExtractor:
    """
    Extracts features from raw network packets for IDS classification
    """
    
    def __init__(self, window_size=10):
        """
        Args:
            window_size: Number of packets to aggregate for features
        """
        self.window_size = window_size
        self.flow_data = defaultdict(lambda: {
            'packets': [],
            'bytes_fwd': 0,
            'bytes_bwd': 0,
            'packets_fwd': 0,
            'packets_bwd': 0,
            'flags': [],
            'timestamps': [],
            'protocols': []
        })
    
    def extract_flow_features(self, packets, src_ip, dst_ip, src_port, dst_port):
        """
        Extract features from a flow (set of packets between two hosts)
        
        Args:
            packets: List of packet objects
            src_ip, dst_ip: Source and destination IP addresses
            src_port, dst_port: Source and destination ports
        
        Returns:
            Dictionary of extracted features
        """
        
        if not packets:
            return None
        
        # Basic flow information
        flow_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
        
        # Temporal features
        timestamps = [p.get('timestamp', time.time()) for p in packets]
        duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0
        
        # Packet and byte counts
        total_packets = len(packets)
        total_bytes = sum([p.get('length', 0) for p in packets])
        
        # Forward and backward packets
        packets_fwd = sum(1 for p in packets if p.get('direction', 'fwd') == 'fwd')
        packets_bwd = total_packets - packets_fwd
        
        bytes_fwd = sum(p.get('length', 0) for p in packets if p.get('direction', 'fwd') == 'fwd')
        bytes_bwd = total_bytes - bytes_fwd
        
        # Packet length statistics
        packet_lengths = [p.get('length', 0) for p in packets]
        
        features = {
            'flow_id': flow_id,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': packets[0].get('protocol', 0),
            'duration': duration,
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'packets_fwd': packets_fwd,
            'packets_bwd': packets_bwd,
            'bytes_fwd': bytes_fwd,
            'bytes_bwd': bytes_bwd,
            'bytes_per_packet_fwd': bytes_fwd / packets_fwd if packets_fwd > 0 else 0,
            'bytes_per_packet_bwd': bytes_bwd / packets_bwd if packets_bwd > 0 else 0,
            'packet_length_mean': np.mean(packet_lengths),
            'packet_length_std': np.std(packet_lengths),
            'packet_length_min': np.min(packet_lengths),
            'packet_length_max': np.max(packet_lengths),
            'inter_arrival_time_mean': self._compute_inter_arrival_time(timestamps),
            'flow_rate': total_packets / duration if duration > 0 else 0,
            'byte_rate': total_bytes / duration if duration > 0 else 0,
            'protocol_distribution': self._get_protocol_dist(packets),
            'flag_count_syn': sum(1 for p in packets if p.get('flags', {}).get('SYN', False)),
            'flag_count_fin': sum(1 for p in packets if p.get('flags', {}).get('FIN', False)),
            'flag_count_rst': sum(1 for p in packets if p.get('flags', {}).get('RST', False)),
            'flag_count_psh': sum(1 for p in packets if p.get('flags', {}).get('PSH', False)),
            'flag_count_ack': sum(1 for p in packets if p.get('flags', {}).get('ACK', False)),
            'flag_count_urg': sum(1 for p in packets if p.get('flags', {}).get('URG', False)),
        }
        
        return features
    
    def _compute_inter_arrival_time(self, timestamps):
        """Calculate mean inter-arrival time between packets"""
        if len(timestamps) < 2:
            return 0
        
        inter_arrival_times = np.diff(sorted(timestamps))
        return np.mean(inter_arrival_times) if len(inter_arrival_times) > 0 else 0
    
    def _get_protocol_dist(self, packets):
        """Get distribution of protocols in flow"""
        protocols = [p.get('protocol', 0) for p in packets]
        total = len(protocols)
        
        protocol_counts = {}
        for proto in set(protocols):
            count = protocols.count(proto)
            protocol_counts[proto] = count / total if total > 0 else 0
        
        return protocol_counts
    
    def extract_statistical_features(self, df):
        """
        Extract statistical features from packet-level data
        Converts packet-level data to flow-level features
        """
        
        flow_features = []
        
        # Group by flow (src_ip:src_port -> dst_ip:dst_port)
        for (src_ip, dst_ip, src_port, dst_port, protocol), group in \
            df.groupby(['src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol']):
            
            packets = group.to_dict('records')
            
            features = self.extract_flow_features(
                packets, src_ip, dst_ip, src_port, dst_port
            )
            
            if features:
                flow_features.append(features)
        
        return pd.DataFrame(flow_features)
    
    def extract_header_features(self, packet_data):
        """
        Extract features from packet headers
        
        Args:
            packet_data: Dictionary containing packet header information
        
        Returns:
            Dictionary of header-based features
        """
        
        return {
            'dst_port_common': self._is_common_port(packet_data.get('dst_port', 0)),
            'protocol_tcp': 1 if packet_data.get('protocol', 0) == 6 else 0,
            'protocol_udp': 1 if packet_data.get('protocol', 0) == 17 else 0,
            'protocol_icmp': 1 if packet_data.get('protocol', 0) == 1 else 0,
            'packet_size': packet_data.get('length', 0),
            'flags_combination': self._encode_flags(packet_data.get('flags', {})),
        }
    
    def _is_common_port(self, port):
        """Check if port is commonly used (80, 443, 22, etc.)"""
        common_ports = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080}
        return 1 if port in common_ports else 0
    
    def _encode_flags(self, flags):
        """Encode TCP flags as numeric value"""
        flag_value = 0
        if flags.get('SYN'): flag_value += 1
        if flags.get('FIN'): flag_value += 2
        if flags.get('RST'): flag_value += 4
        if flags.get('PSH'): flag_value += 8
        if flags.get('ACK'): flag_value += 16
        if flags.get('URG'): flag_value += 32
        return flag_value
    
    def extract_attack_specific_features(self, packets):
        """
        Extract features specific to attack detection
        """
        
        features = {
            'packet_fragmentation': self._detect_fragmentation(packets),
            'icmp_count': sum(1 for p in packets if p.get('protocol', 0) == 1),
            'udp_count': sum(1 for p in packets if p.get('protocol', 0) == 17),
            'tcp_count': sum(1 for p in packets if p.get('protocol', 0) == 6),
            'rst_packet_rate': self._calculate_rst_rate(packets),
            'syn_packet_rate': self._calculate_syn_rate(packets),
            'average_payload_size': self._calculate_avg_payload(packets),
            'zero_length_packets': sum(1 for p in packets if p.get('length', 0) == 0),
        }
        
        return features
    
    def _detect_fragmentation(self, packets):
        """Detect IP fragmentation in packets"""
        fragmented = sum(1 for p in packets if p.get('flags', {}).get('MF', False) or 
                        p.get('fragment_offset', 0) > 0)
        return fragmented / len(packets) if packets else 0
    
    def _calculate_rst_rate(self, packets):
        """Calculate ratio of RST packets"""
        rst_packets = sum(1 for p in packets if p.get('flags', {}).get('RST', False))
        return rst_packets / len(packets) if packets else 0
    
    def _calculate_syn_rate(self, packets):
        """Calculate ratio of SYN packets"""
        syn_packets = sum(1 for p in packets if p.get('flags', {}).get('SYN', False))
        return syn_packets / len(packets) if packets else 0
    
    def _calculate_avg_payload(self, packets):
        """Calculate average payload size"""
        payloads = [p.get('payload_size', 0) for p in packets]
        return np.mean(payloads) if payloads else 0


class CICIDS2017FeatureMapper:
    """
    Maps extracted features to CICIDS2017 dataset features
    Ensures compatibility with benchmark dataset
    """
    
    # CICIDS2017 feature names
    CICIDS2017_FEATURES = [
        ' Destination Port', ' Protocol', ' Flow Duration',
        ' Total Fwd Packets', ' Total Bwd Packets',
        ' Total Length of Fwd Packets', ' Total Length of Bwd Packets',
        ' Fwd Packet Length Mean', ' Bwd Packet Length Mean',
        ' Fwd Packet Length Std', ' Bwd Packet Length Std',
        ' Flow Bytes/s', ' Flow Packets/s',
        ' Init_Win_bytes_forward', ' Init_Win_bytes_backward'
    ]
    
    @staticmethod
    def map_extracted_to_cicids(extracted_features):
        """
        Map extracted network features to CICIDS2017 format
        """
        
        mapped = {
            ' Destination Port': extracted_features.get('dst_port', 0),
            ' Protocol': extracted_features.get('protocol', 0),
            ' Flow Duration': extracted_features.get('duration', 0),
            ' Total Fwd Packets': extracted_features.get('packets_fwd', 0),
            ' Total Bwd Packets': extracted_features.get('packets_bwd', 0),
            ' Total Length of Fwd Packets': extracted_features.get('bytes_fwd', 0),
            ' Total Length of Bwd Packets': extracted_features.get('bytes_bwd', 0),
            ' Fwd Packet Length Mean': extracted_features.get('bytes_per_packet_fwd', 0),
            ' Bwd Packet Length Mean': extracted_features.get('bytes_per_packet_bwd', 0),
            ' Fwd Packet Length Std': 0,  # Would need per-packet data
            ' Bwd Packet Length Std': 0,  # Would need per-packet data
            ' Flow Bytes/s': extracted_features.get('byte_rate', 0),
            ' Flow Packets/s': extracted_features.get('flow_rate', 0),
            ' Init_Win_bytes_forward': 65535,  # Default TCP window size
            ' Init_Win_bytes_backward': 65535,
        }
        
        return mapped


if __name__ == "__main__":
    print("=" * 60)
    print("Network Feature Extractor Test")
    print("=" * 60)
    
    extractor = NetworkFeatureExtractor()
    
    # Simulate packet data
    sample_packets = [
        {
            'timestamp': time.time(),
            'length': 512,
            'direction': 'fwd',
            'protocol': 6,
            'flags': {'SYN': True, 'ACK': False}
        },
        {
            'timestamp': time.time() + 0.001,
            'length': 1024,
            'direction': 'bwd',
            'protocol': 6,
            'flags': {'SYN': True, 'ACK': True}
        },
        {
            'timestamp': time.time() + 0.002,
            'length': 256,
            'direction': 'fwd',
            'protocol': 6,
            'flags': {'ACK': True}
        },
    ]
    
    features = extractor.extract_flow_features(
        sample_packets,
        '192.168.1.100',
        '8.8.8.8',
        45678,
        443
    )
    
    print("\n✅ Extracted Features:")
    for key, value in features.items():
        print(f"  {key}: {value}")
    
    print("\n" + "=" * 60)
    print("Feature extraction complete!")
    print("=" * 60)
