import requests
import json
from datetime import datetime, timedelta
import random


class ThreatIntelligence:
    def __init__(self):
        self.ioc_database = []
        self.threat_feeds = self.initialize_threat_feeds()

    def initialize_threat_feeds(self):
        """Initialize threat intelligence feeds"""
        return {
            'malware_domains': ['malicious.com', 'bad-site.net', 'evil-domain.org'],
            'suspicious_ips': ['192.168.1.100', '10.0.0.50', '172.16.0.25'],
            'known_attackers': ['attacker1@evil.com', 'hacker@bad.org']
        }

    def get_global_threats(self):
        """Get global threat intelligence data"""
        return {
            'threats': [
                {
                    'type': 'Ransomware',
                    'description': 'New ransomware variant targeting healthcare',
                    'severity': 9,
                    'latitude': random.uniform(-90, 90),
                    'longitude': random.uniform(-180, 180),
                    'first_seen': (datetime.now() - timedelta(days=2)).strftime('%Y-%m-%d')
                },
                {
                    'type': 'Phishing',
                    'description': 'Sophisticated phishing campaign using AI',
                    'severity': 7,
                    'latitude': random.uniform(-90, 90),
                    'longitude': random.uniform(-180, 180),
                    'first_seen': (datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d')
                }
            ],
            'trending': [
                {
                    'name': 'LockBit 3.0',
                    'category': 'Ransomware',
                    'severity': 9,
                    'first_seen': '2024-01-15',
                    'description': 'Advanced ransomware-as-a-service'
                },
                {
                    'name': 'PhishingKit v2',
                    'category': 'Phishing',
                    'severity': 7,
                    'first_seen': '2024-01-20',
                    'description': 'Automated phishing campaign toolkit'
                }
            ]
        }

    def add_ioc(self, ioc_type, ioc_value, description):
        """Add new Indicator of Compromise"""
        ioc = {
            'type': ioc_type,
            'value': ioc_value,
            'description': description,
            'added_date': datetime.now().isoformat(),
            'verified': False
        }
        self.ioc_database.append(ioc)

    def get_iocs(self):
        """Get all IOCs"""
        return self.ioc_database

    def check_ioc(self, value):
        """Check if value matches any known IOCs"""
        for ioc in self.ioc_database:
            if ioc['value'] == value:
                return ioc
        return None


# =======================
# MAIN EXECUTION SECTION
# =======================

if __name__ == "__main__":
    ti = ThreatIntelligence()

    print("=== Global Threats ===")
    print(json.dumps(ti.get_global_threats(), indent=4))

    ti.add_ioc("IP", "123.45.67.89", "Test malicious IP")

    print("\n=== IOCs ===")
    print(json.dumps(ti.get_iocs(), indent=4))

    print("\n=== Check IOC ===")
    print(ti.check_ioc("123.45.67.89"))
