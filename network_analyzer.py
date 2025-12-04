import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import json

class NetworkAnalyzer:
    def __init__(self):
        self.traffic_data = []
        self.suspicious_patterns = self.load_suspicious_patterns()
    
    def load_suspicious_patterns(self):
        """Load known suspicious network patterns"""
        return {
            'port_scanning': {'multiple_ports': True, 'short_timeframe': True},
            'data_exfiltration': {'large_uploads': True, 'encrypted': True},
            'c2_communication': {'regular_intervals': True, 'beaconing': True},
            'brute_force': {'multiple_failures': True, 'same_target': True}
        }
    
    def capture_traffic(self, duration=60):
        """Simulate network traffic capture"""
        protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS']
        traffic = []
        
        for i in range(100):  # Generate 100 sample packets
            packet = {
                'timestamp': (datetime.now() - timedelta(seconds=random.randint(0, duration))).isoformat(),
                'source_ip': f"192.168.1.{random.randint(1, 254)}",
                'destination_ip': f"10.0.0.{random.randint(1, 254)}",
                'protocol': random.choice(protocols),
                'source_port': random.randint(1024, 65535),
                'destination_port': random.choice([80, 443, 22, 53, 3389]),
                'size': random.randint(64, 1500),
                'flags': self.generate_flags(),
                'direction': random.choice(['INBOUND', 'OUTBOUND'])
            }
            traffic.append(packet)
        
        self.traffic_data = traffic
        return {'packets': traffic, 'summary': self.analyze_traffic(traffic)}
    
    def generate_flags(self):
        """Generate TCP flags"""
        flags = ['SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG']
        return ' '.join(random.sample(flags, random.randint(1, 3)))
    
    def analyze_traffic(self, traffic_data):
        """Analyze network traffic patterns"""
        total_packets = len(traffic_data)
        protocols = {}
        ports = {}
        
        for packet in traffic_data:
            # Protocol analysis
            proto = packet['protocol']
            protocols[proto] = protocols.get(proto, 0) + 1
            
            # Port analysis
            port = packet['destination_port']
            ports[port] = ports.get(port, 0) + 1
        
        return {
            'total_packets': total_packets,
            'protocol_distribution': protocols,
            'top_ports': dict(sorted(ports.items(), key=lambda x: x[1], reverse=True)[:5]),
            'average_packet_size': np.mean([p['size'] for p in traffic_data]),
            'time_range': f"{traffic_data[0]['timestamp']} to {traffic_data[-1]['timestamp']}"
        }
    
    def detect_suspicious_connections(self, traffic_data):
        """Detect suspicious network connections"""
        suspicious = []
        
        # Check for port scanning
        source_ips = {}
        for packet in traffic_data:
            src_ip = packet['source_ip']
            if src_ip not in source_ips:
                source_ips[src_ip] = set()
            source_ips[src_ip].add(packet['destination_port'])
        
        for ip, ports in source_ips.items():
            if len(ports) > 10:  # More than 10 different ports
                suspicious.append({
                    'source': ip,
                    'destination': 'Multiple',
                    'reason': f'Port scanning detected ({len(ports)} different ports)'
                })
        
        # Check for large data transfers
        for packet in traffic_data:
            if packet['size'] > 1000 and packet['direction'] == 'OUTBOUND':
                suspicious.append({
                    'source': packet['source_ip'],
                    'destination': packet['destination_ip'],
                    'reason': f'Large outbound transfer ({packet["size"]} bytes)'
                })
        
        return suspicious
    
    def generate_topology(self):
        """Generate network topology visualization data"""
        nodes = [
            {'id': 'firewall', 'label': 'Firewall', 'type': 'security', 'x': 0, 'y': 0, 'size': 20, 'color': 'red'},
            {'id': 'router', 'label': 'Router', 'type': 'network', 'x': -2, 'y': 1, 'size': 15, 'color': 'blue'},
            {'id': 'switch', 'label': 'Switch', 'type': 'network', 'x': 2, 'y': 1, 'size': 15, 'color': 'blue'},
            {'id': 'server1', 'label': 'Web Server', 'type': 'server', 'x': -3, 'y': 2, 'size': 12, 'color': 'green'},
            {'id': 'server2', 'label': 'Database', 'type': 'server', 'x': 3, 'y': 2, 'size': 12, 'color': 'green'},
            {'id': 'client1', 'label': 'Workstation 1', 'type': 'client', 'x': -1, 'y': 3, 'size': 10, 'color': 'yellow'},
            {'id': 'client2', 'label': 'Workstation 2', 'type': 'client', 'x': 1, 'y': 3, 'size': 10, 'color': 'yellow'},
        ]
        
        edges = [
            {'from': 'router', 'to': 'firewall', 'from_x': -2, 'from_y': 1, 'to_x': 0, 'to_y': 0},
            {'from': 'firewall', 'to': 'switch', 'from_x': 0, 'from_y': 0, 'to_x': 2, 'to_y': 1},
            {'from': 'router', 'to': 'server1', 'from_x': -2, 'from_y': 1, 'to_x': -3, 'to_y': 2},
            {'from': 'switch', 'to': 'server2', 'from_x': 2, 'from_y': 1, 'to_x': 3, 'to_y': 2},
            {'from': 'switch', 'to': 'client1', 'from_x': 2, 'from_y': 1, 'to_x': -1, 'to_y': 3},
            {'from': 'switch', 'to': 'client2', 'from_x': 2, 'from_y': 1, 'to_x': 1, 'to_y': 3},
        ]
        
        return {'nodes': nodes, 'edges': edges}