import sqlite3
import os
import json
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), 'netaudit.db')

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Targets table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        ip_address TEXT NOT NULL UNIQUE,
        owner TEXT NOT NULL,
        auth_ref TEXT NOT NULL,
        tester_name TEXT NOT NULL DEFAULT 'Pavan Kumar M',
        testing_date TEXT NOT NULL,
        approved_ports TEXT NOT NULL DEFAULT '1-1000, 8080, 8443',
        approved_scans TEXT NOT NULL DEFAULT 'TCP SYN, UDP, Service Version, OS Detection',
        environment TEXT NOT NULL DEFAULT 'Isolated Lab Sandbox (RFC1918 / Localhost)',
        status TEXT NOT NULL DEFAULT 'Authorized',
        confirmed_at TEXT,
        notes TEXT,
        created_at TEXT NOT NULL
    )
    ''')

    # 2. Authorization table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS authorization (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER NOT NULL,
        auth_document_ref TEXT NOT NULL,
        organization TEXT NOT NULL DEFAULT 'RabTech Academy',
        lead_auditor TEXT NOT NULL DEFAULT 'Pavan Kumar M',
        scope_description TEXT NOT NULL,
        restrictions TEXT NOT NULL,
        authorized_from TEXT NOT NULL,
        authorized_to TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        signed_electronically INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
    )
    ''')

    # 3. Scan History table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER NOT NULL,
        scan_type TEXT NOT NULL,
        command_executed TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING', -- PENDING, RUNNING, COMPLETED, FAILED
        start_time TEXT NOT NULL,
        end_time TEXT,
        duration_seconds REAL,
        raw_xml_path TEXT,
        summary TEXT,
        is_demo INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
    )
    ''')

    # 4. Scan Results / Open Ports table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS ports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        target_id INTEGER NOT NULL,
        port_number INTEGER NOT NULL,
        protocol TEXT NOT NULL DEFAULT 'tcp', -- tcp, udp
        state TEXT NOT NULL, -- open, closed, filtered
        service_name TEXT NOT NULL,
        service_version TEXT,
        product TEXT,
        detection_method TEXT DEFAULT 'syn-ack',
        risk_level TEXT DEFAULT 'Low', -- Low, Medium, High, Critical
        recommendation TEXT,
        is_demo INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE CASCADE,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
    )
    ''')

    # 5. Services table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS services (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER NOT NULL,
        port_id INTEGER,
        service_name TEXT NOT NULL,
        product TEXT,
        version TEXT,
        protocol TEXT NOT NULL DEFAULT 'tcp',
        banner TEXT,
        exposure_risk TEXT DEFAULT 'Low',
        mitigation TEXT,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
        FOREIGN KEY (port_id) REFERENCES ports(id) ON DELETE SET NULL
    )
    ''')

    # 6. Packet Captures table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS packet_captures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER,
        filename TEXT NOT NULL,
        file_path TEXT NOT NULL,
        file_size_bytes INTEGER NOT NULL,
        packet_count INTEGER NOT NULL DEFAULT 0,
        capture_duration_seconds REAL DEFAULT 0,
        unencrypted_protocols_found TEXT,
        anomalies_detected INTEGER DEFAULT 0,
        uploaded_at TEXT NOT NULL,
        is_synthetic INTEGER DEFAULT 0,
        status TEXT DEFAULT 'PROCESSED',
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL
    )
    ''')

    # 7. Packet Observations / Flow table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS packet_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        capture_id INTEGER NOT NULL,
        packet_number INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT NOT NULL,
        length INTEGER NOT NULL,
        tcp_flags TEXT,
        dns_query TEXT,
        http_method TEXT,
        http_uri TEXT,
        http_host TEXT,
        tls_sni TEXT,
        is_unencrypted INTEGER DEFAULT 0,
        payload_summary TEXT,
        FOREIGN KEY (capture_id) REFERENCES packet_captures(id) ON DELETE CASCADE
    )
    ''')

    # 8. Anomalies table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS anomalies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id TEXT NOT NULL UNIQUE,
        capture_id INTEGER,
        target_id INTEGER,
        timestamp TEXT NOT NULL,
        source TEXT NOT NULL,
        destination TEXT NOT NULL,
        protocol TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL, -- Low, Medium, High, Critical
        evidence TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        is_demo INTEGER DEFAULT 0,
        FOREIGN KEY (capture_id) REFERENCES packet_captures(id) ON DELETE SET NULL,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL
    )
    ''')

    # 9. Risk Assessment table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS risks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER NOT NULL,
        category TEXT NOT NULL, -- Open Port, Unencrypted Protocol, Service Exposure, Anomaly
        finding_title TEXT NOT NULL,
        likelihood INTEGER NOT NULL CHECK(likelihood >= 1 AND likelihood <= 5),
        impact INTEGER NOT NULL CHECK(impact >= 1 AND impact <= 5),
        risk_score INTEGER NOT NULL,
        risk_rating TEXT NOT NULL, -- Low, Medium, High, Critical
        affected_asset TEXT NOT NULL,
        description TEXT NOT NULL,
        mitigation TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
    )
    ''')

    # 10. Recommendations table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS recommendations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL, -- Firewall, Encryption, Service Hardening, Monitoring, Patching
        priority TEXT NOT NULL, -- Critical, High, Medium, Low
        status TEXT NOT NULL DEFAULT 'Open', -- Open, In Progress, Implemented
        linked_finding TEXT,
        action_plan TEXT NOT NULL,
        impact_analysis TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
    )
    ''')

    # 11. Evidence table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id TEXT NOT NULL UNIQUE,
        filename TEXT NOT NULL,
        file_path TEXT NOT NULL,
        evidence_category TEXT NOT NULL, -- Nmap Scan Screenshot, Nmap XML Output, Wireshark Screenshot, PCAP/PCAPNG, Topology Diagram, Port Scan Report
        description TEXT NOT NULL,
        file_size INTEGER,
        related_target_id INTEGER,
        related_finding TEXT,
        timestamp TEXT NOT NULL,
        FOREIGN KEY (related_target_id) REFERENCES targets(id) ON DELETE SET NULL
    )
    ''')

    # 12. Reports table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        file_path TEXT NOT NULL,
        target_id INTEGER,
        generated_by TEXT NOT NULL DEFAULT 'Pavan Kumar M',
        generated_at TEXT NOT NULL,
        file_size INTEGER,
        status TEXT NOT NULL DEFAULT 'Ready',
        download_count INTEGER DEFAULT 0,
        FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE SET NULL
    )
    ''')

    conn.commit()

    # Seed baseline authorized target & initial audit data if empty
    cursor.execute("SELECT COUNT(*) as count FROM targets")
    if cursor.fetchone()['count'] == 0:
        seed_initial_data(conn)

    conn.close()

def seed_initial_data(conn):
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Target 1: Localhost Sandbox
    cursor.execute('''
    INSERT INTO targets (name, ip_address, owner, auth_ref, tester_name, testing_date, approved_ports, approved_scans, environment, status, confirmed_at, notes, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        'RabTech Localhost Sandbox',
        '127.0.0.1',
        'RabTech Academy Security Lab',
        'RAB-ETH-2026-001',
        'Pavan Kumar M',
        '2026-11-15',
        '1-1000, 8080, 8443',
        'TCP SYN, UDP, Service Version, OS Detection',
        'Isolated Lab Sandbox (Local Loopback)',
        'Authorized',
        now_str,
        'Primary authorized loopback target for ethical port scanning audit validation.',
        now_str
    ))
    target1_id = cursor.lastrowid

    # Target 2: Host-Only Metasploitable Lab VM
    cursor.execute('''
    INSERT INTO targets (name, ip_address, owner, auth_ref, tester_name, testing_date, approved_ports, approved_scans, environment, status, confirmed_at, notes, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        'RabTech Host-Only Lab VM',
        '192.168.56.101',
        'RabTech Academy Security Lab',
        'RAB-ETH-2026-002',
        'Pavan Kumar M',
        '2026-11-15',
        '1-1024, 3306, 8080',
        'TCP SYN, UDP, Service Version, OS Detection',
        'Isolated Host-Only VirtualBox Sandbox',
        'Authorized',
        now_str,
        'Secondary isolated virtual sandbox host simulating multi-service network environment.',
        now_str
    ))
    target2_id = cursor.lastrowid

    # Add Authorization records
    cursor.execute('''
    INSERT INTO authorization (target_id, auth_document_ref, organization, lead_auditor, scope_description, restrictions, authorized_from, authorized_to, is_active, signed_electronically, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        target1_id,
        'AUTH-DOC-RAB-001',
        'RabTech Academy',
        'Pavan Kumar M',
        'Authorized single-day network reconnaissance and port scanning audit for educational internship validation.',
        'Strictly restricted to localhost (127.0.0.1) and internal sandbox IP. DoS testing, destructive exploitation, and public IP scanning are strictly prohibited.',
        '2026-11-15 00:00:00',
        '2026-11-15 23:59:59',
        1,
        1,
        now_str
    ))

    cursor.execute('''
    INSERT INTO authorization (target_id, auth_document_ref, organization, lead_auditor, scope_description, restrictions, authorized_from, authorized_to, is_active, signed_electronically, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        target2_id,
        'AUTH-DOC-RAB-002',
        'RabTech Academy',
        'Pavan Kumar M',
        'Authorized penetration reconnaissance on isolated VirtualBox VM 192.168.56.101.',
        'Host-only network adapter only. No bridging to external or production networks.',
        '2026-11-15 00:00:00',
        '2026-11-15 23:59:59',
        1,
        1,
        now_str
    ))

    # Add baseline demonstration scan history and ports for Target 2 to populate demonstration tables immediately
    cursor.execute('''
    INSERT INTO scan_history (target_id, scan_type, command_executed, status, start_time, end_time, duration_seconds, raw_xml_path, summary, is_demo)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        target2_id,
        'Service Version Detection',
        'nmap -sV 192.168.56.101',
        'COMPLETED',
        '2026-11-15 10:14:22',
        '2026-11-15 10:15:04',
        42.18,
        'evidence/nmap_demo_192_168_56_101.xml',
        'Enumerated 6 open services across TCP ports. Identified legacy unencrypted protocols (FTP, Telnet).',
        1
    ))
    scan1_id = cursor.lastrowid

    # Insert sample baseline ports for demonstration (clearly labeled is_demo = 1)
    demo_ports = [
        (scan1_id, target2_id, 21, 'tcp', 'open', 'ftp', 'vsftpd 2.3.4', 'vsftpd', 'syn-ack', 'High', 'Replace unencrypted FTP with SFTP or FTPS with enforced TLS 1.3.', 1),
        (scan1_id, target2_id, 22, 'tcp', 'open', 'ssh', 'OpenSSH 7.6p1 Ubuntu 4ubuntu0.3', 'OpenSSH', 'syn-ack', 'Low', 'Harden SSH configuration; disable root login and enforce Ed25519 public key auth.', 1),
        (scan1_id, target2_id, 23, 'tcp', 'open', 'telnet', 'Linux telnetd', 'telnetd', 'syn-ack', 'Critical', 'Immediately disable Telnet service. Cleartext terminal session exposes credentials.', 1),
        (scan1_id, target2_id, 53, 'udp', 'open', 'domain', 'dnsmasq 2.79', 'dnsmasq', 'udp-response', 'Medium', 'Restrict DNS recursion to internal subnet and enable DNSSEC validation.', 1),
        (scan1_id, target2_id, 80, 'tcp', 'open', 'http', 'Apache httpd 2.4.29', 'Apache', 'syn-ack', 'Medium', 'Configure HTTP Strict Transport Security (HSTS) and redirect all HTTP traffic to HTTPS (port 443).', 1),
        (scan1_id, target2_id, 3306, 'tcp', 'open', 'mysql', 'MySQL 5.7.25', 'MySQL Community Server', 'syn-ack', 'High', 'Bind MySQL exclusively to 127.0.0.1; block external access via host firewall.', 1),
    ]

    for p in demo_ports:
        cursor.execute('''
        INSERT INTO ports (scan_id, target_id, port_number, protocol, state, service_name, service_version, product, detection_method, risk_level, recommendation, is_demo, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (*p, now_str))

        port_id = cursor.lastrowid
        cursor.execute('''
        INSERT INTO services (target_id, port_id, service_name, product, version, protocol, banner, exposure_risk, mitigation)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            target2_id,
            port_id,
            p[5],
            p[7],
            p[6],
            p[3],
            f"{p[7]} banner banner response",
            p[9],
            p[10]
        ))

    # Add baseline sample anomalies (rule-based detection demonstrations)
    sample_anomalies = [
        ('ANOM-001', None, target2_id, '2026-11-15 10:14:32', '192.168.56.1', '192.168.56.101', 'TELNET', 'Unencrypted protocol transmission observed: cleartext terminal protocol active on Port 23.', 'Critical', 'TCP stream analysis reveals unencrypted interactive session.', 'Terminate Telnet daemon and mandate SSH with public key credentials.', 1),
        ('ANOM-002', None, target2_id, '2026-11-15 10:14:40', '192.168.56.1', '192.168.56.101', 'FTP', 'Unencrypted authentication command transmission: plaintext USER command in FTP payload.', 'High', 'FTP control packet payload carries unencrypted string.', 'Transition to SFTP (Port 22) or FTPS with explicit TLS.', 1),
        ('ANOM-003', None, target2_id, '2026-11-15 10:14:45', '192.168.56.1', '192.168.56.101', 'TCP', 'Rapid TCP SYN connection attempts targeting consecutive ports within 200ms.', 'Medium', '15 SYN packets observed within 180ms window without completing 3-way handshake.', 'Implement rate-limiting and stateful firewall drop rules for aggressive scan bursts.', 1),
        ('ANOM-004', None, target2_id, '2026-11-15 10:15:02', '192.168.56.101', '192.168.56.1', 'DNS', 'Unusual high-frequency DNS PTR queries resolving local inverse addresses.', 'Low', 'Multiple reverse DNS lookups in short sequence during enumeration.', 'Configure local resolver caching and review reverse DNS exposure.', 1),
    ]

    for a in sample_anomalies:
        cursor.execute('''
        INSERT INTO anomalies (observation_id, capture_id, target_id, timestamp, source, destination, protocol, description, severity, evidence, recommended_action, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', a)

    # Add baseline Risk Assessments
    sample_risks = [
        (target2_id, 'Unencrypted Protocol', 'Exposed Plaintext Telnet Service (Port 23)', 4, 5, 20, 'Critical', '192.168.56.101:23', 'Telnet transmits all network data including credentials in plaintext, susceptible to network eavesdropping and session hijacking.', 'Disable Telnet daemon; enforce SSH with MFA and key-based authentication.', now_str),
        (target2_id, 'Unencrypted Protocol', 'Unencrypted FTP Control and Data Channel (Port 21)', 4, 4, 16, 'High', '192.168.56.101:21', 'Standard FTP lacks TLS encryption for authentication and data streams, exposing file contents in transit.', 'Decommission vsftpd 2.3.4 or migrate to SFTP/FTPS.', now_str),
        (target2_id, 'Service Exposure', 'Public Database Port Exposed (MySQL Port 3306)', 3, 4, 12, 'High', '192.168.56.101:3306', 'Database service is directly accessible over the network interface, increasing attack surface for brute-force attacks.', 'Bind MySQL to 127.0.0.1 or restrict network access to application tier using IP whitelisting.', now_str),
        (target2_id, 'Open Port', 'Unencrypted HTTP Web Server Exposed (Port 80)', 3, 3, 9, 'Medium', '192.168.56.101:80', 'HTTP traffic lacks encryption, exposing session tokens and URL query parameters.', 'Deploy TLS certificate (HTTPS Port 443) and enforce HTTP-to-HTTPS redirect.', now_str),
        (target2_id, 'Service Exposure', 'Open DNS Service on Sandbox (Port 53 UDP)', 2, 3, 6, 'Medium', '192.168.56.101:53', 'UDP DNS server can be leveraged in amplification attacks or internal spoofing if recursion is open.', 'Disable open recursion and restrict queries to trusted subnet.', now_str),
        (target2_id, 'Service Hardening', 'SSH Service Exposed on Standard Port (Port 22)', 2, 2, 4, 'Low', '192.168.56.101:22', 'SSH on default port 22 receives frequent automated connection sweeps.', 'Change default port, disable password login, and enforce fail2ban rate limiting.', now_str)
    ]

    for r in sample_risks:
        cursor.execute('''
        INSERT INTO risks (target_id, category, finding_title, likelihood, impact, risk_score, risk_rating, affected_asset, description, mitigation, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', r)

    # Add baseline Recommendations
    sample_recs = [
        (target2_id, 'Disable Insecure Legacy Protocols (Telnet)', 'Service Hardening', 'Critical', 'Open', 'ANOM-001 / Telnet Port 23', 'Disable and uninstall in.telnetd. Verify systemctl disable telnet.socket and block port 23 in iptables.', 'Mitigates 100% of credential sniffing via cleartext terminal access.', now_str),
        (target2_id, 'Migrate FTP to Encrypted SFTP / FTPS', 'Encryption', 'High', 'Open', 'ANOM-002 / FTP Port 21', 'Configure OpenSSH sftp-server subsystem or configure vsftpd with ssl_enable=YES and mandatory TLS 1.3.', 'Guarantees confidentiality and integrity of all data transfers.', now_str),
        (target2_id, 'Restrict Database Access via Firewall & Localhost Binding', 'Firewall', 'High', 'In Progress', 'MySQL Port 3306', 'Edit /etc/mysql/mysql.conf.d/mysqld.cnf: set bind-address = 127.0.0.1. Add iptables drop rule for external 3306.', 'Removes direct network database exposure.', now_str),
        (target2_id, 'Enforce TLS Encryption & HTTPS Redirect on Web Services', 'Encryption', 'Medium', 'In Progress', 'HTTP Port 80', 'Install modern TLS certificate on Apache 2.4. Redirect HTTP (Port 80) to HTTPS (Port 443) with HSTS headers.', 'Protects user sessions and web transactions.', now_str),
        (target2_id, 'Implement Rate Limiting & Network Intrusion Monitoring', 'Monitoring', 'Medium', 'Open', 'ANOM-003 / Rapid SYN attempts', 'Deploy Snort / Suricata IDS and configure fail2ban with iptables to throttle repeated connection bursts.', 'Provides early detection and mitigation of reconnaissance probes.', now_str),
        (target2_id, 'Review and Harden SSH Configuration', 'Service Hardening', 'Low', 'Implemented', 'SSH Port 22', 'Configure PermitRootLogin no, PasswordAuthentication no, and MaxAuthTries 3 in /etc/ssh/sshd_config.', 'Strengthens remote management access security.', now_str)
    ]

    for rec in sample_recs:
        cursor.execute('''
        INSERT INTO recommendations (target_id, title, category, priority, status, linked_finding, action_plan, impact_analysis, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', rec)

    conn.commit()

if __name__ == '__main__':
    init_db()
    print(f"Database initialized successfully at {DB_PATH}")

