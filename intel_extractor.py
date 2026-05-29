#!/usr/bin/env python3
"""
Name: Nmap Intelligence Extractor Pipeline (NIX-Parser)
Author: Kagia Joseph Njuguna
Purpose: Automates raw network data ingestion and compiles tactical triage reports.
"""

import xml.etree.ElementTree as ET
import os

def parse_nmap_xml(xml_file):
    """Parses raw Nmap XML data and extracts high-value targets."""
    if not os.path.exists(xml_file):
        print(f"[-] Error: Source file '{xml_file}' not found.")
        return None

    # Load and parse the XML tree structure
    tree = ET.parse(xml_file)
    root = tree.getroot()
    
    intel_manifest = []

    # Iterate through every host found in the scan data
    for host in root.findall('host'):
        ip_address = host.find('address').get('addr')
        status = host.find('status').get('state')
        
        # Skip dead hosts if any slipped through
        if status != 'up':
            continue
            
        host_data = {
            'ip': ip_address,
            'high_value_ports': [],
            'os_guess': 'Unknown'
        }

        # Extract Operating System guesses if available
        os_element = host.find('os')
        if os_element is not None:
            os_match = os_element.find('osmatch')
            if os_match is not None:
                host_data['os_guess'] = os_match.get('name')

        # Scan through open ports looking for critical entry points
        ports = host.find('ports')
        if ports is not None:
            for port in ports.findall('port'):
                port_id = port.get('portid')
                state = port.find('state').get('state')
                
                if state == 'open':
                    service = port.find('service')
                    service_name = service.get('name') if service is not None else 'Unknown'
                    product = service.get('product') if service is not None else ''
                    version = service.get('version') if service is not None else ''
                    
                    full_service_info = f"{service_name} ({product} {version})".strip()
                    
                    # Tactical Filtering: Flag high-value targets for lateral movement/exploitation
                    if port_id in ['22', '80', '443', '445', '3389', '5985', '5986'] or 'http' in service_name:
                        host_data['high_value_ports'].append({
                            'port': port_id,
                            'service': full_service_info
                        })
                        
        # Only add hosts that have actionable attack surfaces exposed
        if host_data['high_value_ports']:
            intel_manifest.append(host_data)
            
    return intel_manifest


def generate_markdown_report(intel_manifest, output_filename="TARGET_INTELLIGENCE.md"):
    """Generates a structured, professional tactical triage report in Markdown."""
    if not intel_manifest:
        print("[-] Operational Notice: No high-value target vectors discovered in data stream.")
        return

    with open(output_filename, "w") as f:
        # Document Header & Metadata
        f.write("# TACTICAL TARGET INTELLIGENCE REPORT\n")
        f.write(f"**Operational Scope:** Internal Network Evaluation  \n")
        f.write(f"**Automation Status:** Parsed Successfully  \n")
        f.write("---\n\n")
        
        f.write("## Executive Summary\n")
        f.write("The following hosts were identified as high-value targets due to the exposure ")
        f.write("of administrative interfaces, legacy protocols, or critical remote management services. ")
        f.write("Immediate isolation or hardening is recommended for these endpoints.\n\n")
        
        f.write("## Discovered High-Value Targets\n\n")
        
        # Iterate through parsed targets and build markdown tables
        for host in intel_manifest:
            f.write(f"### Target Host: `{host['ip']}`\n")
            f.write(f"* **Inferred Operating System:** {host['os_guess']}\n\n")
            
            # Create a structured data table for exposed ports
            f.write("| Port | Service / Banner Info | Operational Risk Level |\n")
            f.write("| :--- | :--- | :--- |\n")
            
            for p_info in host['high_value_ports']:
                port = p_info['port']
                svc = p_info['service']
                
                # Dynamic risk tagging based on exposed services
                if port in ['445', '3389', '5985']:
                    risk = "🔴 CRITICAL (Remote Access / SMB)"
                elif port in ['22', '443']:
                    risk = "🟡 MEDIUM (Encrypted Admin Portal)"
                else:
                    risk = "🔵 INFO (Standard Web/Service)"
                    
                f.write(f"| `{port}` | {svc} | {risk} |\n")
                
            f.write("\n---\n\n")
            
        # Hardened Blue-Team Defensive Mitigations Section
        f.write("## Strategic Defensive Countermeasures\n")
        f.write("1. **Network Layer Isolation:** Restrict access to administrative ports like `3389` (RDP) and `445` (SMB) using host-based firewalls or network access control lists (ACLs).\n")
        f.write("2. **Disable Legacy Protocol Handlers:** Audit systems for old protocol banners (e.g., SMBv1, HTTP cleartext) and enforce mandatory protocol upgrades (SMBv3, HTTPS).\n")
        f.write("3. **Centralized Log Auditing:** Ensure that network transition logs for these highlighted target ports are actively aggregated into a SIEM for anomaly detection.\n")

    print(f"[+] Operational Report successfully compiled and written to: {output_filename}")


if __name__ == "__main__":
    scan_file = "lab_scan_results.xml"
    
    print("[*] NIX-Parser: Shifting into operational processing mode...")
    targets = parse_nmap_xml(scan_file)
    
    if targets:
        print(f"[+] Successfully extracted intelligence for {len(targets)} active targets.")
        generate_markdown_report(targets)
