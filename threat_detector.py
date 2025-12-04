import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
from datetime import datetime, timedelta
import random
import hashlib

class ThreatDetector:
    def __init__(self):
        self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
        self.scaler = StandardScaler()
        self.threat_database = self.initialize_threat_database()
        self.is_trained = False
        
    def initialize_threat_database(self):
        """Initialize with sample threat data"""
        return {
            'threats': [],
            'patterns': {
                'ddos': {'port_scan': True, 'high_volume': True, 'multiple_ips': True},
                'malware': {'suspicious_process': True, 'file_modification': True},
                'brute_force': {'failed_logins': True, 'multiple_attempts': True}
            }
        }
    
    def train_anomaly_detector(self, network_data):
        """Train the anomaly detection model"""
        try:
            # Prepare features for training
            features = self.extract_features(network_data)
            scaled_features = self.scaler.fit_transform(features)
            
            # Train the model
            self.anomaly_detector.fit(scaled_features)
            self.is_trained = True
            
            return True
        except Exception as e:
            print(f"Training failed: {e}")
            return False
    
    def extract_features(self, data):
        """Extract features for anomaly detection"""
        features = []
        
        for entry in data:
            feature_vector = [
                entry.get('packet_size', 0),
                entry.get('protocol_type', 0),
                entry.get('source_port', 0),
                entry.get('destination_port', 0),
                entry.get('flag_count', 0),
                entry.get('duration', 0)
            ]
            features.append(feature_vector)
        
        return np.array(features)
    
    def detect_anomalies(self, real_time_data):
        """Detect anomalies in real-time data"""
        if not self.is_trained:
            return []
        
        features = self.extract_features(real_time_data)
        scaled_features = self.scaler.transform(features)
        
        predictions = self.anomaly_detector.predict(scaled_features)
        anomaly_scores = self.anomaly_detector.decision_function(scaled_features)
        
        anomalies = []
        for i, (pred, score) in enumerate(zip(predictions, anomaly_scores)):
            if pred == -1:  # Anomaly detected
                anomaly = {
                    'id': hashlib.md5(str(i).encode()).hexdigest()[:8],
                    'timestamp': datetime.now().isoformat(),
                    'data_point': real_time_data[i],
                    'anomaly_score': abs(score),
                    'severity': self.calculate_severity(abs(score))
                }
                anomalies.append(anomaly)
        
        return anomalies
    
    def calculate_severity(self, anomaly_score):
        """Calculate threat severity based on anomaly score"""
        if anomaly_score > 0.3:
            return "CRITICAL"
        elif anomaly_score > 0.2:
            return "HIGH"
        elif anomaly_score > 0.1:
            return "MEDIUM"
        else:
            return "LOW"
    
    def simulate_attack(self, attack_type):
        """Simulate different types of cyber attacks"""
        simulated_threats = []
        
        if attack_type == "DDoS Attack":
            threats = self.simulate_ddos_attack()
        elif attack_type == "Malware Infection":
            threats = self.simulate_malware_infection()
        elif attack_type == "Port Scanning":
            threats = self.simulate_port_scanning()
        elif attack_type == "Data Exfiltration":
            threats = self.simulate_data_exfiltration()
        else:
            threats = []
        
        # Add threats to database
        self.threat_database['threats'].extend(threats)
        return threats
    
    def simulate_ddos_attack(self):
        """Simulate DDoS attack patterns"""
        threats = []
        base_time = datetime.now()
        
        for i in range(50):  # Simulate 50 attack packets
            threat = {
                'id': f"ddos_{i}",
                'timestamp': (base_time + timedelta(seconds=i*0.1)).isoformat(),
                'type': 'DDoS',
                'source_ip': f"192.168.1.{random.randint(1, 50)}",
                'target_ip': "10.0.0.1",
                'protocol': 'TCP',
                'port': 80,
                'severity': 'CRITICAL',
                'description': f'DDoS attack packet from 192.168.1.x to web server',
                'anomaly_score': random.uniform(0.3, 0.9)
            }
            threats.append(threat)
        
        return threats
    
    def simulate_malware_infection(self):
        """Simulate malware infection patterns"""
        threats = []
        base_time = datetime.now()
        
        malware_indicators = [
            "Suspicious process creation",
            "Registry modification",
            "File encryption activity",
            "Network beaconing",
            "Privilege escalation attempt"
        ]
        
        for i, indicator in enumerate(malware_indicators):
            threat = {
                'id': f"malware_{i}",
                'timestamp': (base_time + timedelta(minutes=i)).isoformat(),
                'type': 'Malware',
                'source_ip': "INTERNAL",
                'target_ip': "INTERNAL",
                'process': f"malware_process_{i}.exe",
                'severity': 'HIGH',
                'description': f'Malware indicator: {indicator}',
                'anomaly_score': random.uniform(0.2, 0.8)
            }
            threats.append(threat)
        
        return threats
    
    def simulate_port_scanning(self):
        """Simulate port scanning activity"""
        threats = []
        base_time = datetime.now()
        
        for port in range(20, 30):  # Scan ports 20-29
            threat = {
                'id': f"portscan_{port}",
                'timestamp': (base_time + timedelta(seconds=port-20)).isoformat(),
                'type': 'Port Scanning',
                'source_ip': f"10.0.0.{random.randint(100, 200)}",
                'target_ip': "192.168.1.10",
                'port': port,
                'severity': 'MEDIUM',
                'description': f'Port scanning detected on port {port}',
                'anomaly_score': random.uniform(0.1, 0.4)
            }
            threats.append(threat)
        
        return threats
    
    def simulate_data_exfiltration(self):
        """Simulate data exfiltration attempts"""
        threats = []
        base_time = datetime.now()
        
        exfiltration_patterns = [
            "Large outbound transfer to unknown IP",
            "Data compression before transfer",
            "Encrypted channel to external server",
            "Scheduled data exports"
        ]
        
        for i, pattern in enumerate(exfiltration_patterns):
            threat = {
                'id': f"exfil_{i}",
                'timestamp': (base_time + timedelta(minutes=i*5)).isoformat(),
                'type': 'Data Exfiltration',
                'source_ip': "INTERNAL",
                'target_ip': f"45.67.8{random.randint(10, 99)}.{random.randint(1, 255)}",
                'data_size': random.randint(1000, 50000),
                'severity': 'HIGH',
                'description': f'Data exfiltration: {pattern}',
                'anomaly_score': random.uniform(0.25, 0.7)
            }
            threats.append(threat)
        
        return threats
    
    def generate_threat_timeline(self, hours=24):
        """Generate threat timeline data"""
        timeline = {'time': [], 'threats': []}
        base_time = datetime.now() - timedelta(hours=hours)
        
        for i in range(hours):
            current_time = base_time + timedelta(hours=i)
            threat_count = random.randint(0, 10)  # Simulate varying threat levels
            
            timeline['time'].append(current_time.strftime("%H:%M"))
            timeline['threats'].append(threat_count)
        
        return timeline
    
    def get_attack_statistics(self):
        """Get attack type statistics"""
        return {
            'types': ['DDoS', 'Malware', 'Port Scan', 'Brute Force', 'Data Theft'],
            'counts': [45, 32, 28, 15, 8]
        }
    
    def get_recent_threats(self, count=10):
        """Get recent threats from database"""
        if not self.threat_database['threats']:
            # Generate sample threats if none exist
            self.simulate_attack("DDoS Attack")
        
        # Return most recent threats
        return sorted(
            self.threat_database['threats'],
            key=lambda x: x['timestamp'],
            reverse=True
        )[:count]
    
    def analyze_threat(self, threat_id):
        """Analyze a specific threat in detail"""
        threat = next((t for t in self.threat_database['threats'] if t['id'] == threat_id), None)
        
        if not threat:
            return {
                'details': {'error': 'Threat not found'},
                'recommendations': ['No analysis available']
            }
        
        analysis = {
            'details': threat,
            'recommendations': self.generate_recommendations(threat)
        }
        
        return analysis
    
    def generate_recommendations(self, threat):
        """Generate security recommendations based on threat type"""
        recommendations = {
            'DDoS': [
                "Implement rate limiting on web servers",
                "Configure DDoS protection in firewall",
                "Contact ISP for upstream filtering",
                "Monitor network bandwidth usage"
            ],
            'Malware': [
                "Isolate affected system from network",
                "Run antivirus scan with latest definitions",
                "Check for suspicious processes and services",
                "Review system logs for infection vector"
            ],
            'Port Scanning': [
                "Block source IP in firewall",
                "Implement intrusion detection rules",
                "Monitor for follow-up attack patterns",
                "Consider implementing port knocking"
            ],
            'Data Exfiltration': [
                "Block outbound connections to destination IP",
                "Review data access logs",
                "Implement data loss prevention rules",
                "Conduct forensic analysis on source system"
            ]
        }
        
        return recommendations.get(threat['type'], [
            "Monitor system for further suspicious activity",
            "Review security controls and update if necessary"
        ])