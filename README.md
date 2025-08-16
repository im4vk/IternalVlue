# EternalBlue Educational Defense Suite

A comprehensive educational toolkit for understanding and defending against EternalBlue (MS17-010) attacks. This suite provides technical analysis, detection tools, and defense strategies for cybersecurity professionals.

## 🚨 IMPORTANT DISCLAIMER

**This toolkit is designed for educational and defensive purposes ONLY.** 
- Use only in authorized lab environments or your own systems
- Do not use for unauthorized access or malicious activities
- Respect all applicable laws and ethical guidelines

## 📁 Repository Contents

### Core Documentation
- **`TECHNICAL_ANALYSIS.md`** - Deep technical analysis of EternalBlue exploit mechanics
- **`DEFENSE_GUIDE.md`** - Comprehensive defense and mitigation strategies
- **`detection_rules.yaml`** - IDS/SIEM rules for various security platforms

### Practical Tools
- **`eternalblue_detector.py`** - Network traffic analyzer for EternalBlue patterns
- **`pcap_tester.py`** - Safe testing framework for detection rule validation
- **`requirements.txt`** - Python dependencies

## 🚀 Quick Start

### 1. Setup Environment

```bash
# Clone or navigate to the eternal_blue directory
cd /path/to/eternal_blue

# Install Python dependencies
pip3 install -r requirements.txt

# Make scripts executable
chmod +x eternalblue_detector.py pcap_tester.py
```

### 2. Generate Test Traffic

Create synthetic test traffic for detection validation:

```bash
# Generate test PCAP with various EternalBlue patterns
python3 pcap_tester.py -o test_traffic.pcap
```

### 3. Test Detection Capabilities

Analyze the generated traffic:

```bash
# Run detector against test traffic
python3 eternalblue_detector.py -r test_traffic.pcap -v

# Monitor live network traffic (requires root/admin)
sudo python3 eternalblue_detector.py -i eth0 -v
```

### 4. Deploy Detection Rules

Choose your security platform and deploy appropriate rules from `detection_rules.yaml`:

- **Suricata/Snort**: Copy rules to `/etc/suricata/rules/`
- **Zeek**: Deploy custom scripts to Zeek installation
- **Elastic**: Import queries via Kibana Security Rules
- **Splunk**: Add searches to Splunk environment

## 🛠️ Tool Usage

### EternalBlue Detector

**Purpose**: Analyzes network traffic for EternalBlue exploitation patterns

**Basic Usage**:
```bash
# Analyze PCAP file
python3 eternalblue_detector.py -r traffic.pcap

# Live monitoring
sudo python3 eternalblue_detector.py -i eth0

# Verbose output with detailed analysis
python3 eternalblue_detector.py -r traffic.pcap -v
```

**Detection Capabilities**:
- SMBv1 legacy protocol usage
- Suspicious transaction sizes
- FEA list anomalies
- Kernel shellcode patterns
- Heap grooming behavior
- DoublePulsar indicators

**Output**: 
- Real-time colored alerts
- JSON export of all findings
- Statistical summary

### PCAP Test Generator

**Purpose**: Creates synthetic traffic patterns for testing detection rules

**Basic Usage**:
```bash
# Generate comprehensive test suite
python3 pcap_tester.py -o eternalblue_test.pcap

# Custom output location
python3 pcap_tester.py -o /path/to/custom_test.pcap
```

**Generated Scenarios**:
- Normal SMBv2/3 traffic (baseline)
- SMBv1 negotiation attempts
- Suspicious transaction patterns
- Heap grooming simulation
- EternalBlue-like exploitation simulation

## 📊 Detection Rule Deployment

### Suricata/Snort Setup

```bash
# Copy rules to Suricata
sudo cp detection_rules.yaml /etc/suricata/rules/eternalblue.rules

# Update suricata.yaml
echo "  - eternalblue.rules" >> /etc/suricata/suricata.yaml

# Restart Suricata
sudo systemctl restart suricata
```

### Zeek/Bro Setup

```bash
# Copy Zeek scripts
sudo cp zeek_scripts/* /opt/zeek/share/zeek/site/

# Add to local.zeek
echo "@load ./eternalblue-detect.zeek" >> /opt/zeek/share/zeek/site/local.zeek

# Deploy configuration
sudo zeekctl deploy
```

### Elastic Stack Integration

1. Import detection rules via Kibana → Security → Rules
2. Deploy Winlogbeat/Filebeat with SMB logging enabled
3. Create custom dashboards using provided queries

### Splunk Integration

1. Add detection searches to Splunk apps
2. Configure data inputs for SMB logs
3. Set up automated alerting

## 🔬 Educational Lab Setup

### Safe Testing Environment

1. **Isolated Network**: Use completely isolated lab network
2. **Virtual Machines**: Deploy vulnerable VMs (pre-MS17-010 patches)
3. **Monitoring Tools**: Install Zeek, Suricata, or other monitoring
4. **Traffic Generation**: Use provided tools to generate test patterns

### Recommended Lab Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Attacker VM   │    │  Monitoring     │    │   Target VM     │
│   (Kali Linux)  │────│   (Ubuntu +     │────│  (Win 7 SP1)    │
│                 │    │   Zeek/Suricata)│    │  Unpatched      │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         └───────────────────────┴───────────────────────┘
                        Isolated Lab Network
                         (No Internet Access)
```

### Learning Objectives

After completing this lab, you should understand:

- **Technical Mechanics**: How EternalBlue exploits SMBv1 vulnerabilities
- **Attack Patterns**: Network and host indicators of exploitation
- **Detection Methods**: Multiple approaches to identify attacks
- **Defense Strategies**: Comprehensive protection mechanisms
- **Incident Response**: Proper procedures when attacks are detected

## 📈 Performance Considerations

### Resource Requirements

**EternalBlue Detector**:
- CPU: Minimal impact on modern systems
- Memory: ~50MB for typical analysis
- Disk: Logs and alerts scale with traffic volume
- Network: No performance impact (passive analysis)

**PCAP Test Generator**:
- CPU: Light during generation
- Memory: ~100MB for large test suites
- Disk: Generated PCAPs typically 1-10MB

### Optimization Tips

1. **Live Monitoring**: Use interface filtering for high-traffic networks
2. **PCAP Analysis**: Process large files in chunks if memory limited
3. **Alert Volume**: Tune detection thresholds based on environment
4. **Storage**: Implement log rotation for continuous monitoring

## 🔧 Troubleshooting

### Common Issues

**Permission Errors**:
```bash
# Fix: Run with appropriate privileges
sudo python3 eternalblue_detector.py -i eth0
```

**Missing Dependencies**:
```bash
# Fix: Install all requirements
pip3 install -r requirements.txt
```

**No Traffic Detected**:
- Verify interface name: `ip link show`
- Check firewall rules blocking port 445
- Ensure SMB traffic exists on network

**False Positives**:
- Tune detection thresholds in code
- Add whitelist for known good sources
- Adjust alert severity levels

### Debug Mode

Enable verbose logging for troubleshooting:

```bash
python3 eternalblue_detector.py -r traffic.pcap -v
```

## 🎯 Advanced Usage

### Custom Rule Development

Extend detection capabilities by modifying the detector:

```python
# Add custom signature to eternalblue_detector.py
self.signatures['custom_pattern'] = [b'\x48\x89\xe5\x48\x83\xec']

# Implement custom detection function
def detect_custom_pattern(self, packet_data):
    # Your custom detection logic here
    pass
```

### Integration with SIEM

Export alerts to external systems:

```python
# Modify generate_alert() function to send to SIEM
def generate_alert(self, alert_type, message, packet=None, severity='LOW'):
    # Existing code...
    
    # Send to SIEM
    siem_payload = {
        'timestamp': timestamp,
        'alert_type': alert_type,
        'severity': severity,
        'message': message
    }
    requests.post('https://siem.company.com/api/alerts', json=siem_payload)
```

### Automated Testing

Create continuous validation pipelines:

```bash
#!/bin/bash
# automated_test.sh - Continuous detection testing

# Generate fresh test traffic
python3 pcap_tester.py -o daily_test.pcap

# Run detector
python3 eternalblue_detector.py -r daily_test.pcap > test_results.txt

# Validate expected alerts were generated
if grep -q "ETERNALBLUE_FEA_PATTERN" test_results.txt; then
    echo "✓ Detection working correctly"
else
    echo "✗ Detection may be failing"
    exit 1
fi
```

## 📚 Further Reading

### Technical References
- **CVE-2017-0144**: Official vulnerability details
- **MS17-010**: Microsoft security bulletin
- **Shadow Brokers**: Historical context of leak
- **WannaCry Analysis**: Real-world impact studies

### Security Resources
- **MITRE ATT&CK**: T1210 - Exploitation of Remote Services
- **NIST Framework**: Detection and response guidelines
- **SANS**: EternalBlue incident response procedures

### Training Materials
- **Cybrary**: EternalBlue technical courses
- **SANS**: Incident handling workshops
- **Offensive Security**: Advanced penetration testing

## 🤝 Contributing

This is an educational toolkit. Contributions are welcome for:

- Additional detection signatures
- Performance optimizations
- Documentation improvements
- New testing scenarios

Please ensure all contributions maintain the educational/defensive focus.

## ⚖️ Legal and Ethical Guidelines

### Authorized Use Only
- Only use in environments you own or have explicit permission to test
- Respect all applicable laws and regulations
- Follow responsible disclosure for any vulnerabilities found

### Educational Purpose
- This toolkit teaches defensive cybersecurity skills
- Understanding attack techniques helps build better defenses
- Knowledge should be used to protect, not harm

### Professional Development
- Ideal for SOC analysts, incident responders, network defenders
- Supports CISSP, GCIH, GCFA, and other security certifications
- Practical skills for enterprise security roles

---

**Remember**: The best defense is a comprehensive understanding of the attack. Use this knowledge responsibly to protect systems and users.
