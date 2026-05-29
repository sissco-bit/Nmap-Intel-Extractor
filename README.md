# Nmap Intelligence Extractor Pipeline (NIX-Parser)

An automated network reconnaissance parser that digests raw XML data streams from Nmap, identifies high-value corporate entry points, and auto-compiles tactical markdown triage reports for defenders and penetration testers.

## 🛠️ Operational Purpose
During large-scale corporate network evaluations, analyzing massive grepable or text-based Nmap outputs introduces severe analytical latency. Black-hat attackers optimize their discovery windows through automation; defenders must do the same. 

This security tool parses structured XML data formats programmatically, immediately isolating critical administrative interfaces (RDP, WinRM, SSH), cleartext protocols, and exposed internal storage services (SMB). It closes the gap between raw data collection and actionable infrastructure hardening.

## 🚀 Technical Core & Architecture
- **Inbuilt Parsing:** Leverages Python’s native `xml.etree.ElementTree` to navigate abstract data schemas efficiently without bloated third-party framework dependencies.
- **Targeted Surface Filtering:** Scans host arrays dynamically and surfaces exposed attack surfaces mapped to specific exploitation vectors (e.g., Active Directory lateral movement vectors or unauthorized access panels).
- **Automated Logging & Reporting:** Directly translates backend dictionary structures into clear, executive-ready markdown reports containing contextual risk metrics.

## 💻 Script Usage & Deployment

### 1. Generate Raw Lab Ingestion Data
Run an aggressive service and operating system identification scan within your lab network, ensuring you output the telemetry format as XML:
```bash
nmap -sV -O -p- --open 10.0.0.0/24 -oX lab_scan_results.xml
