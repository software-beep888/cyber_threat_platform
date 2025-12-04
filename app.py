import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import time
import threading
from datetime import datetime, timedelta
import json
import base64
from threat_detector import ThreatDetector
from network_analyzer import NetworkAnalyzer
from malware_scanner import MalwareScanner
from threat_intelligence import ThreatIntelligence
import warnings
warnings.filterwarnings('ignore')

# Page configuration
st.set_page_config(
    page_title="CyberShield AI - Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for cybersecurity theme
st.markdown("""
<style>
    .cyber-header {
        font-size: 3.5rem;
        background: linear-gradient(45deg, #00ff87, #60efff);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-align: center;
        font-weight: bold;
        margin-bottom: 1rem;
        text-shadow: 0 0 30px rgba(0, 255, 135, 0.3);
    }
    .threat-critical {
        background: linear-gradient(135deg, #ff416c, #ff4b2b);
        padding: 0.5rem;
        border-radius: 5px;
        color: white;
        font-weight: bold;
        border-left: 5px solid #ff0000;
    }
    .threat-high {
        background: linear-gradient(135deg, #ff9966, #ff5e62);
        padding: 0.5rem;
        border-radius: 5px;
        color: white;
        font-weight: bold;
        border-left: 5px solid #ff4500;
    }
    .threat-medium {
        background: linear-gradient(135deg, #f9d423, #ff4e50);
        padding: 0.5rem;
        border-radius: 5px;
        color: black;
        font-weight: bold;
        border-left: 5px solid #ffa500;
    }
    .threat-low {
        background: linear-gradient(135deg, #a8ff78, #78ffd6);
        padding: 0.5rem;
        border-radius: 5px;
        color: black;
        font-weight: bold;
        border-left: 5px solid #32cd32;
    }
    .security-metric {
        background: rgba(0, 0, 0, 0.7);
        padding: 1rem;
        border-radius: 10px;
        border: 1px solid #00ff87;
        color: white;
    }
    .network-flow {
        background: rgba(0, 0, 0, 0.8);
        padding: 0.5rem;
        margin: 0.2rem 0;
        border-radius: 5px;
        border-left: 4px solid #60efff;
        font-family: 'Courier New', monospace;
    }
</style>
""", unsafe_allow_html=True)

class CyberThreatPlatform:
    def __init__(self):
        self.threat_detector = ThreatDetector()
        self.network_analyzer = NetworkAnalyzer()
        self.malware_scanner = MalwareScanner()
        self.threat_intel = ThreatIntelligence()
        self.is_monitoring = False
        self.monitoring_thread = None
        
    def run(self):
        st.markdown('<h1 class="cyber-header">🛡️ CyberShield AI</h1>', unsafe_allow_html=True)
        st.markdown('<h3 style="text-align: center; color: #60efff;">Advanced Threat Intelligence Platform</h3>', unsafe_allow_html=True)
        
        # Sidebar
        self.setup_sidebar()
        
        # Main content based on selected tab
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "📊 Live Dashboard", 
            "🌐 Network Monitor", 
            "🦠 Malware Analysis",
            "📡 Threat Intelligence",
            "⚙️ Security Controls"
        ])
        
        with tab1:
            self.show_live_dashboard()
        
        with tab2:
            self.show_network_monitor()
        
        with tab3:
            self.show_malware_analysis()
        
        with tab4:
            self.show_threat_intelligence()
        
        with tab5:
            self.show_security_controls()
    
    def setup_sidebar(self):
        st.sidebar.title("🔧 Control Panel")
        
        # Monitoring controls
        st.sidebar.subheader("Live Monitoring")
        col1, col2 = st.sidebar.columns(2)
        
        with col1:
            if st.button("🚀 Start Monitoring", use_container_width=True):
                self.start_monitoring()
        
        with col2:
            if st.button("🛑 Stop Monitoring", use_container_width=True):
                self.stop_monitoring()
        
        # Simulation controls
        st.sidebar.subheader("Threat Simulation")
        threat_type = st.sidebar.selectbox(
            "Simulate Attack",
            ["None", "DDoS Attack", "Malware Infection", "Port Scanning", "Data Exfiltration"]
        )
        
        if st.sidebar.button("Launch Simulation", use_container_width=True):
            self.simulate_attack(threat_type)
        
        # System status
        st.sidebar.subheader("System Status")
        self.display_system_status()
    
    def start_monitoring(self):
        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitoring_thread = threading.Thread(target=self.monitoring_worker)
            self.monitoring_thread.daemon = True
            self.monitoring_thread.start()
            st.sidebar.success("🟢 Live monitoring started")
    
    def stop_monitoring(self):
        self.is_monitoring = False
        st.sidebar.warning("🟡 Monitoring stopped")
    
    def monitoring_worker(self):
        """Background thread for continuous monitoring"""
        while self.is_monitoring:
            # Simulate real-time threat detection
            time.sleep(2)
    
    def simulate_attack(self, attack_type):
        if attack_type != "None":
            simulated_threats = self.threat_detector.simulate_attack(attack_type)
            st.session_state['simulated_threats'] = simulated_threats
            st.sidebar.error(f"🔴 {attack_type} simulation launched!")
    
    def display_system_status(self):
        status_data = {
            "Threat Level": "LOW",
            "Active Threats": 2,
            "Network Health": "EXCELLENT",
            "Last Scan": datetime.now().strftime("%H:%M:%S"),
            "Protected Devices": 45,
            "Firewall Status": "ACTIVE"
        }
        
        for key, value in status_data.items():
            st.sidebar.metric(key, value)
    
    def show_live_dashboard(self):
        st.subheader("🎯 Real-Time Security Dashboard")
        
        # Create columns for metrics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            self.display_metric("🚨 Critical Threats", 3, "critical")
        
        with col2:
            self.display_metric("⚠️ High Severity", 7, "high")
        
        with col3:
            self.display_metric("🔍 Suspicious Activity", 12, "medium")
        
        with col4:
            self.display_metric("🛡️ Blocked Attacks", 156, "low")
        
        # Real-time charts
        col1, col2 = st.columns(2)
        
        with col1:
            self.show_threat_timeline()
        
        with col2:
            self.show_attack_types_chart()
        
        # Recent threats table
        st.subheader("🔍 Recent Threat Alerts")
        self.show_recent_threats()
    
    def display_metric(self, title, value, level):
        css_class = f"threat-{level}"
        st.markdown(f"""
        <div class="security-metric">
            <h3 style="margin:0; font-size:1.2rem;">{title}</h3>
            <div class="{css_class}" style="font-size: 2rem; text-align: center; margin: 0.5rem 0;">
                {value}
            </div>
        </div>
        """, unsafe_allow_html=True)
    
    def show_threat_timeline(self):
        """Display threat timeline chart"""
        # Generate sample timeline data
        hours = 24
        timeline_data = self.threat_detector.generate_threat_timeline(hours)
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatter(
            x=timeline_data['time'],
            y=timeline_data['threats'],
            mode='lines+markers',
            name='Threat Activity',
            line=dict(color='#ff4b2b', width=3),
            marker=dict(size=6, color='#ff416c')
        ))
        
        fig.update_layout(
            title="🕒 Threat Activity Timeline (24h)",
            xaxis_title="Time",
            yaxis_title="Threat Count",
            template="plotly_dark",
            height=300
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    def show_attack_types_chart(self):
        """Display attack types distribution"""
        attack_data = self.threat_detector.get_attack_statistics()
        
        fig = go.Figure(data=[
            go.Pie(
                labels=attack_data['types'],
                values=attack_data['counts'],
                hole=0.4,
                marker_colors=['#ff416c', '#ff4b2b', '#ff9966', '#ff5e62', '#f9d423']
            )
        ])
        
        fig.update_layout(
            title="🎯 Attack Type Distribution",
            template="plotly_dark",
            height=300
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    def show_recent_threats(self):
        """Display recent threats table"""
        threats = self.threat_detector.get_recent_threats()
        
        for threat in threats:
            col1, col2, col3, col4 = st.columns([3, 2, 1, 1])
            
            with col1:
                st.write(f"**{threat['description']}**")
                st.write(f"Source: `{threat['source_ip']}` → Target: `{threat['target_ip']}`")
            
            with col2:
                st.write(f"Type: {threat['type']}")
                st.write(f"Time: {threat['timestamp']}")
            
            with col3:
                threat_class = f"threat-{threat['severity'].lower()}"
                st.markdown(f'<div class="{threat_class}">{threat["severity"]}</div>', 
                           unsafe_allow_html=True)
            
            with col4:
                if st.button("🔍 Analyze", key=threat['id']):
                    self.analyze_specific_threat(threat['id'])
            
            st.divider()
    
    def analyze_specific_threat(self, threat_id):
        """Analyze a specific threat in detail"""
        threat_analysis = self.threat_detector.analyze_threat(threat_id)
        
        st.subheader(f"🔬 Threat Analysis: {threat_id}")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**Threat Details**")
            st.json(threat_analysis['details'])
        
        with col2:
            st.write("**Recommended Actions**")
            for action in threat_analysis['recommendations']:
                st.write(f"• {action}")
    
    def show_network_monitor(self):
        st.subheader("🌐 Real-Time Network Traffic Analysis")
        
        # Start network monitoring
        if st.button("📡 Start Network Capture", type="primary"):
            with st.spinner("Capturing network traffic..."):
                network_data = self.network_analyzer.capture_traffic()
                st.session_state.network_data = network_data
        
        if 'network_data' in st.session_state:
            self.display_network_analysis(st.session_state.network_data)
        
        # Network topology visualization
        st.subheader("🕸️ Network Topology")
        self.show_network_topology()
    
    def display_network_analysis(self, network_data):
        """Display network analysis results"""
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("**📊 Traffic Summary**")
            summary = self.network_analyzer.analyze_traffic(network_data)
            
            for key, value in summary.items():
                st.metric(key, value)
        
        with col2:
            st.write("**🚨 Suspicious Connections**")
            suspicious = self.network_analyzer.detect_suspicious_connections(network_data)
            
            for conn in suspicious:
                st.error(f"`{conn['source']}` → `{conn['destination']}` | {conn['reason']}")
        
        # Packet flow visualization
        st.subheader("📨 Packet Flow Analysis")
        self.show_packet_flow(network_data)
    
    def show_network_topology(self):
        """Display network topology graph"""
        topology = self.network_analyzer.generate_topology()
        
        # Create network graph
        fig = go.Figure()
        
        # Add nodes
        for node in topology['nodes']:
            fig.add_trace(go.Scatter(
                x=[node['x']], y=[node['y']],
                mode='markers+text',
                marker=dict(size=node['size'], color=node['color']),
                text=[node['label']],
                textposition="middle center",
                name=node['type']
            ))
        
        # Add edges
        for edge in topology['edges']:
            fig.add_trace(go.Scatter(
                x=[edge['from_x'], edge['to_x']],
                y=[edge['from_y'], edge['to_y']],
                mode='lines',
                line=dict(color='rgba(96, 239, 255, 0.6)', width=2),
                showlegend=False
            ))
        
        fig.update_layout(
            title="Network Topology Map",
            showlegend=True,
            template="plotly_dark",
            height=500,
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False)
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    def show_packet_flow(self, network_data):
        """Display animated packet flow"""
        packets = network_data.get('packets', [])[:10]  # Show first 10 packets
        
        for packet in packets:
            with st.container():
                st.markdown(f"""
                <div class="network-flow">
                    [{packet['timestamp']}] {packet['protocol']}: {packet['source']} → {packet['destination']}
                    | Size: {packet['size']} bytes | Flags: {packet.get('flags', 'N/A')}
                </div>
                """, unsafe_allow_html=True)
    
    def show_malware_analysis(self):
        st.subheader("🦠 Advanced Malware Analysis")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("### File Scanner")
            uploaded_file = st.file_uploader("Upload file for analysis", type=['exe', 'dll', 'pdf', 'doc', 'docx'])
            
            if uploaded_file is not None:
                with st.spinner("Analyzing file for malware..."):
                    scan_result = self.malware_scanner.scan_file(uploaded_file)
                    self.display_scan_results(scan_result)
        
        with col2:
            st.write("### Memory Analysis")
            if st.button("Scan Running Processes", use_container_width=True):
                with st.spinner("Analyzing system processes..."):
                    process_scan = self.malware_scanner.scan_processes()
                    self.display_process_scan(process_scan)
        
        # YARA Rules Manager
        st.subheader("📋 YARA Rules Management")
        self.manage_yara_rules()
    
    def display_scan_results(self, scan_result):
        """Display malware scan results"""
        st.write("### Scan Results")
        
        if scan_result['malicious']:
            st.error(f"🚨 MALICIOUS FILE DETECTED!")
            st.write(f"**Threat Name:** {scan_result['threat_name']}")
            st.write(f"**Confidence:** {scan_result['confidence']}%")
            st.write(f"**Detection Engine:** {scan_result['engine']}")
            
            st.write("**Indicators of Compromise:**")
            for ioc in scan_result['iocs']:
                st.write(f"• {ioc}")
        else:
            st.success("✅ File appears to be clean")
            st.write(f"**Scan Date:** {scan_result['scan_time']}")
            st.write(f"**File Hash:** `{scan_result['file_hash']}`")
    
    def display_process_scan(self, process_scan):
        """Display process scan results"""
        suspicious_count = sum(1 for p in process_scan if p['suspicious'])
        
        st.metric("Suspicious Processes", suspicious_count)
        
        for process in process_scan:
            if process['suspicious']:
                st.warning(f"⚠️ {process['name']} (PID: {process['pid']}) - {process['reason']}")
    
    def manage_yara_rules(self):
        """YARA rules management interface"""
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("### Current Rules")
            rules = self.malware_scanner.get_yara_rules()
            
            for rule in rules:
                with st.expander(f"📜 {rule['name']}"):
                    st.code(rule['content'], language='c')
        
        with col2:
            st.write("### Add New Rule")
            rule_name = st.text_input("Rule Name")
            rule_content = st.text_area("YARA Rule Content", height=200)
            
            if st.button("Add Rule") and rule_name and rule_content:
                self.malware_scanner.add_yara_rule(rule_name, rule_content)
                st.success("Rule added successfully!")
    
    def show_threat_intelligence(self):
        st.subheader("📡 Global Threat Intelligence")
        
        # Fetch threat intelligence
        with st.spinner("Fetching latest threat intelligence..."):
            threat_intel = self.threat_intel.get_global_threats()
        
        # Display threat intelligence
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("### 🌍 Global Threat Map")
            self.show_threat_map(threat_intel)
        
        with col2:
            st.write("### 🔥 Trending Threats")
            self.show_trending_threats(threat_intel)
        
        # IOC Management
        st.subheader("🎯 Indicators of Compromise (IOCs)")
        self.manage_iocs()
    
    def show_threat_map(self, threat_intel):
        """Display global threat map"""
        fig = go.Figure()
        
        # Add threat data points
        for threat in threat_intel['threats']:
            fig.add_trace(go.Scattergeo(
                lon=[threat['longitude']],
                lat=[threat['latitude']],
                text=threat['description'],
                marker=dict(
                    size=threat['severity'] * 5,
                    color='red',
                    opacity=0.7
                ),
                name=threat['type']
            ))
        
        fig.update_layout(
            title='Global Threat Activity',
            geo=dict(
                showland=True,
                landcolor='rgb(243, 243, 243)',
                countrycolor='rgb(204, 204, 204)',
            ),
            height=400
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    def show_trending_threats(self, threat_intel):
        """Display trending threats"""
        for threat in threat_intel['trending']:
            with st.container():
                col1, col2 = st.columns([3, 1])
                
                with col1:
                    st.write(f"**{threat['name']}**")
                    st.write(f"Type: {threat['category']}")
                    st.write(f"Active Since: {threat['first_seen']}")
                
                with col2:
                    st.metric("Severity", threat['severity'])
                
                st.progress(threat['severity'] / 10)
                st.divider()
    
    def manage_iocs(self):
        """Manage Indicators of Compromise"""
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("### Add New IOC")
            ioc_type = st.selectbox("IOC Type", ["IP Address", "Domain", "File Hash", "URL"])
            ioc_value = st.text_input("IOC Value")
            ioc_description = st.text_area("Description")
            
            if st.button("Add IOC") and ioc_value:
                self.threat_intel.add_ioc(ioc_type, ioc_value, ioc_description)
                st.success("IOC added to database!")
        
        with col2:
            st.write("### IOC Database")
            iocs = self.threat_intel.get_iocs()
            
            for ioc in iocs[:5]:  # Show first 5
                st.write(f"`{ioc['value']}` - {ioc['type']}")
                st.caption(ioc['description'])
    
    def show_security_controls(self):
        st.subheader("⚙️ Security Control Center")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.write("### Firewall Rules")
            self.manage_firewall_rules()
        
        with col2:
            st.write("### IDS/IPS Settings")
            self.manage_ids_settings()
        
        # Security automation
        st.subheader("🤖 Security Automation")
        self.setup_automation_rules()
    
    def manage_firewall_rules(self):
        """Firewall rules management"""
        rules = [
            {"name": "Block SSH Brute Force", "status": "Active", "action": "Block"},
            {"name": "Allow HTTP/HTTPS", "status": "Active", "action": "Allow"},
            {"name": "Block Known Malicious IPs", "status": "Active", "action": "Block"},
        ]
        
        for rule in rules:
            col1, col2, col3 = st.columns([3, 2, 2])
            with col1:
                st.write(rule['name'])
            with col2:
                st.write(rule['status'])
            with col3:
                st.write(rule['action'])
        
        # Add new rule
        with st.expander("Add New Firewall Rule"):
            new_rule_name = st.text_input("Rule Name")
            new_rule_action = st.selectbox("Action", ["Allow", "Block", "Log"])
            if st.button("Add Rule"):
                st.success(f"Rule '{new_rule_name}' added!")
    
    def manage_ids_settings(self):
        """IDS/IPS settings management"""
        settings = {
            "Detection Sensitivity": st.slider("Sensitivity", 1, 10, 7),
            "Auto-Block Threats": st.checkbox("Automatically block detected threats", True),
            "Email Alerts": st.checkbox("Send email alerts for critical threats", True),
            "Log Retention": st.selectbox("Log Retention Period", ["30 days", "90 days", "1 year"])
        }
        
        if st.button("Save IDS Settings"):
            st.success("IDS settings updated!")
    
    def setup_automation_rules(self):
        """Setup security automation rules"""
        st.write("### Automated Response Rules")
        
        rule1 = st.checkbox("🛑 Automatically block IPs with multiple failed login attempts")
        rule2 = st.checkbox("📧 Send alert when new critical vulnerability is detected")
        rule3 = st.checkbox("🔒 Quarantine files with suspicious behavior")
        rule4 = st.checkbox("🌐 Block traffic from countries with high threat activity")
        
        if st.button("Apply Automation Rules"):
            active_rules = sum([rule1, rule2, rule3, rule4])
            st.success(f"{active_rules} automation rules activated!")

if __name__ == "__main__":
    platform = CyberThreatPlatform()
    platform.run()