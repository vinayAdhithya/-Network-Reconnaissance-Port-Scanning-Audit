import os
import re
import time
from datetime import datetime
from scapy.all import (
    rdpcap, wrpcap, Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
)

UNENCRYPTED_PORTS = {
    21: 'FTP',
    23: 'TELNET',
    80: 'HTTP',
    110: 'POP3',
    143: 'IMAP',
    8080: 'HTTP-ALT'
}

def mask_sensitive_payload(raw_bytes: bytes) -> str:
    """
    Masks credentials or sensitive authorization payloads to protect private information.
    Restricts credential demonstrations to synthetic lab tokens.
    """
    try:
        text = raw_bytes.decode('utf-8', errors='ignore')
    except Exception:
        text = str(raw_bytes)

    # Mask Basic auth headers
    text = re.sub(r'(Authorization:\s*Basic\s+)[A-Za-z0-9+/=]+', r'\1[MASKED_AUTH_TOKEN]', text, flags=re.IGNORECASE)
    # Mask FTP / Telnet password inputs
    text = re.sub(r'(PASS(?:WORD)?\s+)[^\r\n]+', r'\1[MASKED_SYNTHETIC_CREDENTIAL]', text, flags=re.IGNORECASE)
    text = re.sub(r'(user(?:name)?\s*[:=]\s*)[^\s;&]+', r'\1[SYNTHETIC_USER]', text, flags=re.IGNORECASE)
    # Mask cookies or session tokens
    text = re.sub(r'(Cookie:\s*[^;\r\n]*?session(?:id)?=)[^;\r\n]+', r'\1[MASKED_SESSION_ID]', text, flags=re.IGNORECASE)

    # Truncate for readable payload summary
    clean_lines = [line.strip() for line in text.splitlines() if line.strip()]
    summary = " | ".join(clean_lines[:3])
    if len(summary) > 200:
        summary = summary[:197] + "..."
    return summary or "[Binary payload]"

def parse_tcp_flags(tcp_layer) -> str:
    """
    Extracts human-readable TCP flags from Scapy TCP packet.
    """
    flags = []
    if tcp_layer.flags.S:
        flags.append("SYN")
    if tcp_layer.flags.A:
        flags.append("ACK")
    if tcp_layer.flags.F:
        flags.append("FIN")
    if tcp_layer.flags.R:
        flags.append("RST")
    if tcp_layer.flags.P:
        flags.append("PSH")
    if tcp_layer.flags.U:
        flags.append("URG")
    return "+".join(flags) if flags else "NONE"

def analyze_pcap_file(pcap_path: str, max_packets: int = 500):
    """
    Analyzes an offline PCAP/PCAPNG file using Scapy.
    Extracts metadata, protocols, unencrypted traffic, and triggers rule-based anomaly detection.
    """
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    packets = rdpcap(pcap_path)
    total_packets = len(packets)
    
    observations = []
    anomalies = []
    unencrypted_protocols = set()
    
    # Tracking for anomaly rules
    syn_attempts = {} # src_ip -> [timestamps]
    port_targets = {} # (src_ip, dst_ip) -> set(ports)
    dns_queries = []
    
    start_time_val = None
    end_time_val = None

    for idx, pkt in enumerate(packets[:max_packets], start=1):
        pkt_time = float(pkt.time)
        if start_time_val is None:
            start_time_val = pkt_time
        end_time_val = pkt_time
        
        dt_str = datetime.fromtimestamp(pkt_time).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        pkt_len = len(pkt)
        
        src_ip = "0.0.0.0"
        dst_ip = "0.0.0.0"
        src_port = None
        dst_port = None
        protocol = "OTHER"
        tcp_flags = ""
        dns_query = None
        http_method = None
        http_uri = None
        http_host = None
        tls_sni = None
        is_unencrypted = 0
        payload_summary = ""

        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst

        # Check Transport layer
        if TCP in pkt:
            protocol = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            tcp_flags = parse_tcp_flags(pkt[TCP])
            
            # Check for unencrypted ports
            if dst_port in UNENCRYPTED_PORTS or src_port in UNENCRYPTED_PORTS:
                is_unencrypted = 1
                proto_name = UNENCRYPTED_PORTS.get(dst_port) or UNENCRYPTED_PORTS.get(src_port)
                unencrypted_protocols.add(proto_name)
                protocol = proto_name

            # Check for SSH
            if dst_port == 22 or src_port == 22:
                protocol = "SSH"

            # Check for HTTPS / TLS
            if dst_port == 443 or src_port == 443:
                protocol = "HTTPS"
                # Check for TLS Client Hello SNI
                if Raw in pkt:
                    raw_data = bytes(pkt[Raw])
                    if len(raw_data) > 5 and raw_data[0] == 0x16: # Handshake
                        protocol = "TLS"
                        # Simple SNI probe if present
                        if b'\x00\x00' in raw_data:
                            match = re.search(rb'([a-zA-Z0-9_\-]{2,}\.[a-zA-Z0-9_\-\.]{2,})', raw_data)
                            if match:
                                try:
                                    tls_sni = match.group(1).decode('ascii')
                                except Exception:
                                    pass

            # Raw payload parsing
            if Raw in pkt:
                raw_bytes = bytes(pkt[Raw])
                payload_summary = mask_sensitive_payload(raw_bytes)
                
                # Check for HTTP text
                if raw_bytes.startswith((b'GET ', b'POST ', b'HEAD ', b'PUT ', b'DELETE ', b'OPTIONS ')):
                    protocol = "HTTP"
                    is_unencrypted = 1
                    unencrypted_protocols.add("HTTP")
                    try:
                        lines = raw_bytes.split(b'\r\n')
                        first_line = lines[0].decode('utf-8', errors='ignore').split(' ')
                        if len(first_line) >= 2:
                            http_method = first_line[0]
                            http_uri = first_line[1]
                        for line in lines[1:]:
                            if line.lower().startswith(b'host:'):
                                http_host = line.split(b':', 1)[1].strip().decode('utf-8', errors='ignore')
                    except Exception:
                        pass
                        
        elif UDP in pkt:
            protocol = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            
            if DNS in pkt or dst_port == 53 or src_port == 53:
                protocol = "DNS"
                if pkt.haslayer(DNSQR) and pkt[DNSQR].qname:
                    try:
                        dns_query = pkt[DNSQR].qname.decode('utf-8').rstrip('.')
                        dns_queries.append((src_ip, dns_query, pkt_time))
                    except Exception:
                        dns_query = str(pkt[DNSQR].qname)
                        
            if Raw in pkt:
                payload_summary = mask_sensitive_payload(bytes(pkt[Raw]))

        elif ICMP in pkt:
            protocol = "ICMP"
            payload_summary = f"Type={pkt[ICMP].type} Code={pkt[ICMP].code}"

        # Anomaly tracking
        if TCP in pkt:
            # Flag anomalies
            if tcp_flags in ["SYN+FIN", "FIN", "NULL", "SYN+FIN+PSH+URG", "NONE"]:
                anomalies.append({
                    "observation_id": f"OBS-FLG-{idx:04d}",
                    "timestamp": dt_str,
                    "source": f"{src_ip}:{src_port}",
                    "destination": f"{dst_ip}:{dst_port}",
                    "protocol": "TCP",
                    "description": f"Suspicious TCP flag combination observed: {tcp_flags} (indicative of non-standard port probe or scanning technique).",
                    "severity": "High",
                    "evidence": f"Packet #{idx}: TCP Flags [{tcp_flags}] without standard handshake sequence.",
                    "recommended_action": "Configure firewall to drop malformed TCP flag combinations (XMAS / NULL / SYN-FIN scans)."
                })

            # Check rapid SYN burst / port scan pattern
            if tcp_flags == "SYN":
                syn_attempts.setdefault(src_ip, []).append((pkt_time, dst_port, dst_ip))
                port_targets.setdefault((src_ip, dst_ip), set()).add(dst_port)

        # Unencrypted protocol anomaly
        if is_unencrypted and protocol in ['TELNET', 'FTP', 'HTTP']:
            anomalies.append({
                "observation_id": f"OBS-CLR-{idx:04d}",
                "timestamp": dt_str,
                "source": f"{src_ip}:{src_port}",
                "destination": f"{dst_ip}:{dst_port}",
                "protocol": protocol,
                "description": f"Cleartext unencrypted protocol activity ({protocol}). Network payloads transmitted without cryptographic confidentiality.",
                "severity": "Critical" if protocol == 'TELNET' else ("High" if protocol == 'FTP' else "Medium"),
                "evidence": f"Packet #{idx}: Protocol={protocol}, Payload Summary: {payload_summary[:80]}",
                "recommended_action": f"Decommission {protocol} in favor of encrypted counterpart (SSH, SFTP, HTTPS)."
            })

        observations.append({
            "packet_number": idx,
            "timestamp": dt_str,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "length": pkt_len,
            "tcp_flags": tcp_flags,
            "dns_query": dns_query,
            "http_method": http_method,
            "http_uri": http_uri,
            "http_host": http_host,
            "tls_sni": tls_sni,
            "is_unencrypted": is_unencrypted,
            "payload_summary": payload_summary
        })

    # Rule: Excessive Connection Attempts / Port Scan Pattern
    for (s_ip, d_ip), p_set in port_targets.items():
        if len(p_set) >= 5:
            anomalies.append({
                "observation_id": f"OBS-SCN-{len(anomalies)+1:03d}",
                "timestamp": observations[-1]["timestamp"] if observations else datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "source": s_ip,
                "destination": d_ip,
                "protocol": "TCP",
                "description": f"Reconnaissance behavior: Sequential connection sweep across {len(p_set)} distinct ports within capture window.",
                "severity": "High",
                "evidence": f"Host {s_ip} sent SYN packets to {len(p_set)} destination ports on {d_ip} (Ports: {sorted(list(p_set))[:8]}...).",
                "recommended_action": "Implement intrusion prevention drop rules and dynamic connection throttling for unauthorized scan sweeps."
            })

    # Rule: Unusual DNS Query Patterns
    if len(dns_queries) >= 10:
        anomalies.append({
            "observation_id": f"OBS-DNS-{len(anomalies)+1:03d}",
            "timestamp": observations[-1]["timestamp"] if observations else datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "source": dns_queries[0][0],
            "destination": "DNS Resolver",
            "protocol": "DNS",
            "description": f"High query volume: {len(dns_queries)} DNS lookup requests observed in rapid succession.",
            "severity": "Medium",
            "evidence": f"Rapid lookup sequence including queries: {', '.join([q[1] for q in dns_queries[:5]])}...",
            "recommended_action": "Investigate internal DNS resolution rates and verify DNS cache configuration."
        })

    duration_sec = round((end_time_val - start_time_val), 2) if (start_time_val and end_time_val) else 0.0

    return {
        "total_packets": total_packets,
        "parsed_packets": len(observations),
        "duration_seconds": duration_sec,
        "unencrypted_protocols": list(unencrypted_protocols),
        "observations": observations,
        "anomalies": anomalies
    }

def generate_synthetic_lab_pcap(filepath: str):
    """
    Creates an authentic, synthetic lab capture file (.pcap) containing controlled test traffic:
    - TCP SYN reconnaissance sweep against sandbox ports (21, 22, 23, 80, 443, 3306)
    - Synthetic cleartext FTP authentication (demonstration credentials masked)
    - Synthetic cleartext Telnet banner session
    - HTTP cleartext request for audit documentation
    - Encrypted TLS ClientHello packet
    - Standard DNS query and response
    """
    packets = []
    t = time.time() - 120 # 2 minutes ago
    
    src_tester = "192.168.56.1"
    dst_sandbox = "192.168.56.101"

    # 1. DNS Resolution
    dns_req = Ether()/IP(src=src_tester, dst="192.168.56.2")/UDP(sport=54321, dport=53)/DNS(rd=1, qd=DNSQR(qname="sandbox.rabtech.local"))
    dns_req.time = t
    packets.append(dns_req)
    t += 0.05
    
    # 2. TCP SYN Reconnaissance Sweep
    recon_ports = [21, 22, 23, 80, 443, 3306, 8080]
    for p in recon_ports:
        syn = Ether()/IP(src=src_tester, dst=dst_sandbox)/TCP(sport=49152+p, dport=p, flags="S", seq=1000+p)
        syn.time = t
        packets.append(syn)
        t += 0.02
        
        # SYN-ACK response
        syn_ack = Ether()/IP(src=dst_sandbox, dst=src_tester)/TCP(sport=p, dport=49152+p, flags="SA", seq=5000+p, ack=1001+p)
        syn_ack.time = t
        packets.append(syn_ack)
        t += 0.02

    # 3. HTTP GET request (Unencrypted protocol demonstration)
    http_syn = Ether()/IP(src=src_tester, dst=dst_sandbox)/TCP(sport=51200, dport=80, flags="S", seq=2000)
    http_syn.time = t
    packets.append(http_syn)
    t += 0.01
    http_syn_ack = Ether()/IP(src=dst_sandbox, dst=src_tester)/TCP(sport=80, dport=51200, flags="SA", seq=6000, ack=2001)
    http_syn_ack.time = t
    packets.append(http_syn_ack)
    t += 0.01
    http_req = Ether()/IP(src=src_tester, dst=dst_sandbox)/TCP(sport=51200, dport=80, flags="PA", seq=2001, ack=6001)/Raw(
        b"GET /audit/test HTTP/1.1\r\nHost: sandbox.rabtech.local\r\nUser-Agent: NetAuditPro-Auditor/1.0\r\nAccept: */*\r\n\r\n"
    )
    http_req.time = t
    packets.append(http_req)
    t += 0.05

    # 4. Synthetic FTP Control traffic (synthetic lab credentials only)
    ftp_pkt = Ether()/IP(src=src_tester, dst=dst_sandbox)/TCP(sport=51201, dport=21, flags="PA", seq=3000, ack=7000)/Raw(
        b"USER intern_demo\r\nPASS synthetic_lab_test_pass\r\n"
    )
    ftp_pkt.time = t
    packets.append(ftp_pkt)
    t += 0.05

    # 5. Synthetic Telnet session banner (Unencrypted terminal warning)
    telnet_pkt = Ether()/IP(src=dst_sandbox, dst=src_tester)/TCP(sport=23, dport=51202, flags="PA", seq=4000, ack=8000)/Raw(
        b"RabTech Metasploitable Sandbox - Telnet Console Service (Legacy Unencrypted)\r\nlogin: "
    )
    telnet_pkt.time = t
    packets.append(telnet_pkt)
    t += 0.05

    # 6. Malformed TCP Flag combination probe (SYN+FIN Anomaly trigger)
    malformed_probe = Ether()/IP(src=src_tester, dst=dst_sandbox)/TCP(sport=51203, dport=139, flags="SF", seq=9999)
    malformed_probe.time = t
    packets.append(malformed_probe)
    t += 0.05

    # 7. ICMP Echo Request/Reply
    icmp_req = Ether()/IP(src=src_tester, dst=dst_sandbox)/ICMP(type=8, code=0)
    icmp_req.time = t
    packets.append(icmp_req)
    t += 0.01
    icmp_rep = Ether()/IP(src=dst_sandbox, dst=src_tester)/ICMP(type=0, code=0)
    icmp_rep.time = t
    packets.append(icmp_rep)

    wrpcap(filepath, packets)
    return filepath

