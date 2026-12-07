from datetime import datetime
from database import get_db_connection
from models import calculate_risk

def compute_target_risk_assessment(target_id: int):
    """
    Computes comprehensive risk scores, risk matrix, port exposure findings,
    unencrypted protocol risks, and generates actionable security recommendations.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Fetch target details
    cursor.execute("SELECT * FROM targets WHERE id = ?", (target_id,))
    target = cursor.fetchone()
    if not target:
        conn.close()
        return None

    # Fetch all open ports for this target
    cursor.execute('''
    SELECT * FROM ports 
    WHERE target_id = ? AND state = 'open'
    ORDER BY port_number ASC
    ''', (target_id,))
    open_ports = [dict(row) for row in cursor.fetchall()]

    # Fetch anomalies for this target
    cursor.execute('''
    SELECT * FROM anomalies 
    WHERE target_id = ? OR target_id IS NULL
    ORDER BY id DESC
    ''', (target_id,))
    anomalies = [dict(row) for row in cursor.fetchall()]

    # Fetch existing risks
    cursor.execute("SELECT * FROM risks WHERE target_id = ?", (target_id,))
    existing_risks = [dict(row) for row in cursor.fetchall()]

    # Generate 5x5 Risk Matrix
    # Matrix rows: Likelihood 5 down to 1, columns: Impact 1 to 5
    matrix = {f"{l}_{i}": [] for l in range(1, 6) for i in range(1, 6)}
    for r in existing_risks:
        l = r['likelihood']
        i = r['impact']
        key = f"{l}_{i}"
        if key in matrix:
            matrix[key].append(r['finding_title'])

    # Category breakdowns
    category_summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }
    for r in existing_risks:
        rating = r['risk_rating']
        if rating in category_summary:
            category_summary[rating] += 1

    # Unencrypted protocol detection
    unencrypted_findings = []
    for p in open_ports:
        port_num = p['port_number']
        proto = p['protocol'].lower()
        svc = (p['service_name'] or '').lower()
        
        if port_num == 23 or 'telnet' in svc:
            unencrypted_findings.append({
                "port": port_num,
                "protocol": "Telnet",
                "risk": "Critical",
                "finding": "Cleartext Telnet terminal service enabled",
                "recommendation": "Disable Telnet daemon; mandate SSH."
            })
        elif port_num == 21 or 'ftp' in svc:
            unencrypted_findings.append({
                "port": port_num,
                "protocol": "FTP",
                "risk": "High",
                "finding": "Unencrypted FTP control & data channels exposed",
                "recommendation": "Migrate to SFTP (Port 22) or FTPS with TLS 1.3."
            })
        elif port_num == 80 or (port_num == 8080 and 'http' in svc):
            unencrypted_findings.append({
                "port": port_num,
                "protocol": "HTTP",
                "risk": "Medium",
                "finding": "Plaintext HTTP web transmission",
                "recommendation": "Deploy TLS certificate; redirect HTTP to HTTPS."
            })

    # Fetch recommendations
    cursor.execute("SELECT * FROM recommendations WHERE target_id = ?", (target_id,))
    recommendations = [dict(row) for row in cursor.fetchall()]

    conn.close()

    total_risks = len(existing_risks)
    avg_score = round(sum(r['risk_score'] for r in existing_risks) / max(1, total_risks), 1)

    return {
        "target": dict(target),
        "total_risks": total_risks,
        "average_risk_score": avg_score,
        "category_summary": category_summary,
        "risk_matrix": matrix,
        "risks": existing_risks,
        "open_ports_count": len(open_ports),
        "unencrypted_findings": unencrypted_findings,
        "anomalies_count": len(anomalies),
        "recommendations": recommendations
    }

def auto_generate_recommendations_from_findings(target_id: int):
    """
    Evaluates latest port scan and anomaly findings to automatically synthesize
    actionable security recommendations.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("SELECT * FROM ports WHERE target_id = ? AND state = 'open'", (target_id,))
    ports = cursor.fetchall()

    for p in ports:
        port_num = p['port_number']
        svc = (p['service_name'] or '').lower()
        
        if port_num == 23 or 'telnet' in svc:
            cursor.execute('''
            INSERT OR IGNORE INTO recommendations (target_id, title, category, priority, status, linked_finding, action_plan, impact_analysis, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (target_id, 'Decommission Telnet Service (Port 23)', 'Service Hardening', 'Critical', 'Open', f'Port {port_num} ({svc})',
                  'Uninstall telnet server package. Update firewall to reject inbound TCP packets on port 23.',
                  'Prevents interception of cleartext credentials across network transit.', now_str))

        if port_num == 21 or 'ftp' in svc:
            cursor.execute('''
            INSERT OR IGNORE INTO recommendations (target_id, title, category, priority, status, linked_finding, action_plan, impact_analysis, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (target_id, 'Transition FTP to Encrypted SFTP / FTPS', 'Encryption', 'High', 'Open', f'Port {port_num} ({svc})',
                  'Configure OpenSSH sftp-server subsystem or enable TLS in vsftpd configuration.',
                  'Eliminates cleartext credential transmission during authentication.', now_str))

        if port_num == 80:
            cursor.execute('''
            INSERT OR IGNORE INTO recommendations (target_id, title, category, priority, status, linked_finding, action_plan, impact_analysis, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (target_id, 'Enforce HTTPS & HSTS on Web Services', 'Encryption', 'Medium', 'In Progress', f'Port {port_num} (HTTP)',
                  'Install trusted TLS certificate on port 443; set up 301 redirect from HTTP to HTTPS.',
                  'Protects web sessions and cookies from man-in-the-middle sniffing.', now_str))

        if port_num in [3306, 5432, 27017]:
            cursor.execute('''
            INSERT OR IGNORE INTO recommendations (target_id, title, category, priority, status, linked_finding, action_plan, impact_analysis, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (target_id, 'Bind Database Listener to Localhost', 'Firewall', 'High', 'Open', f'Port {port_num} ({svc})',
                  'Modify database bind-address configuration to 127.0.0.1 and block external ingress in host firewall.',
                  'Eliminates direct remote brute-force attack vectors against database engine.', now_str))

    conn.commit()
    conn.close()

