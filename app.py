import os
import io
import csv
import json
import time
from datetime import datetime
from flask import Flask, request, jsonify, send_file, send_from_directory
from flask_cors import CORS
from werkzeug.utils import secure_filename

from database import init_db, get_db_connection
from models import is_authorized_sandbox_ip, calculate_risk, sanitize_scan_type
from nmap_scanner import execute_nmap_scan, SCAN_STATUS, find_nmap_binary, parse_nmap_xml
from packet_analyzer import analyze_pcap_file, generate_synthetic_lab_pcap
from risk_engine import compute_target_risk_assessment, auto_generate_recommendations_from_findings
from report_generator import build_pdf_report

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
UPLOADS_DIR = os.path.join(os.path.dirname(__file__), 'uploads')
EVIDENCE_DIR = os.path.join(BASE_DIR, 'evidence')
REPORTS_DIR = os.path.join(BASE_DIR, 'reports')

os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(EVIDENCE_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

app = Flask(__name__)
CORS(app)

ALLOWED_PCAP_EXTENSIONS = {'pcap', 'pcapng', 'cap'}
ALLOWED_EVIDENCE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'xml', 'pcap', 'pcapng', 'pdf', 'txt'}

def allowed_file(filename, allowed_set):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed_set

# Initialize DB on startup
init_db()

# ============================================================================
# HEALTH & SYSTEM STATUS
# ============================================================================
@app.route('/api/health', methods=['GET'])
def health_check():
    nmap_bin = find_nmap_binary()
    return jsonify({
        "status": "healthy",
        "service": "NetAudit Pro Backend API",
        "timestamp": datetime.now().isoformat(),
        "nmap_available": bool(nmap_bin),
        "nmap_path": nmap_bin or "Native Sandbox Engine Active (Fallback)",
        "python_version": "3.14.4",
        "database": "SQLite active",
        "environment": "RabTech Academy Cybersecurity Lab"
    })

# ============================================================================
# MAIN DASHBOARD AGGREGATE
# ============================================================================
@app.route('/api/dashboard/stats', methods=['GET'])
def get_dashboard_stats():
    conn = get_db_connection()
    c = conn.cursor()

    # Targets
    c.execute("SELECT COUNT(*) as count FROM targets")
    total_targets = c.fetchone()['count']

    # Ports counts
    c.execute("SELECT COUNT(*) as count FROM ports")
    total_scanned_ports = c.fetchone()['count']

    c.execute("SELECT COUNT(*) as count FROM ports WHERE state = 'open'")
    open_ports = c.fetchone()['count']

    c.execute("SELECT COUNT(*) as count FROM ports WHERE state = 'closed'")
    closed_ports = c.fetchone()['count']

    c.execute("SELECT COUNT(*) as count FROM ports WHERE state = 'filtered'")
    filtered_ports = c.fetchone()['count']

    # Detected services
    c.execute("SELECT COUNT(DISTINCT service_name) as count FROM ports WHERE state = 'open'")
    detected_services = c.fetchone()['count']

    # Detected protocols
    c.execute("SELECT COUNT(DISTINCT protocol) as count FROM ports")
    detected_protocols = c.fetchone()['count']

    # Anomalies
    c.execute("SELECT COUNT(*) as count FROM anomalies")
    suspicious_observations = c.fetchone()['count']

    # Audit Completion Percentage
    # Formula based on completed scan types, packet analysis, and report generation
    c.execute("SELECT COUNT(DISTINCT scan_type) as count FROM scan_history WHERE status = 'COMPLETED'")
    completed_scans = c.fetchone()['count']
    c.execute("SELECT COUNT(*) as count FROM packet_captures")
    pcap_count = c.fetchone()['count']
    c.execute("SELECT COUNT(*) as count FROM reports")
    reports_count = c.fetchone()['count']

    score_units = min(completed_scans * 15, 60) + (20 if pcap_count > 0 else 0) + (20 if reports_count > 0 else 0)
    audit_completion_pct = min(100, max(15, score_units))

    # Port distribution by state & proto
    c.execute("SELECT state, COUNT(*) as count FROM ports GROUP BY state")
    port_state_dist = [dict(r) for r in c.fetchall()]

    c.execute("SELECT protocol, COUNT(*) as count FROM ports GROUP BY protocol")
    proto_dist = [dict(r) for r in c.fetchall()]

    c.execute("SELECT service_name, COUNT(*) as count FROM ports WHERE state = 'open' GROUP BY service_name ORDER BY count DESC LIMIT 8")
    service_dist = [dict(r) for r in c.fetchall()]

    c.execute("SELECT risk_rating, COUNT(*) as count FROM risks GROUP BY risk_rating")
    risk_dist = [dict(r) for r in c.fetchall()]

    # Recent scans
    c.execute('''
    SELECT sh.*, t.name as target_name, t.ip_address as target_ip 
    FROM scan_history sh 
    JOIN targets t ON sh.target_id = t.id 
    ORDER BY sh.id DESC LIMIT 5
    ''')
    recent_scans = [dict(r) for r in c.fetchall()]

    # Check if data contains demo data
    c.execute("SELECT COUNT(*) as count FROM ports WHERE is_demo = 1")
    demo_count = c.fetchone()['count']

    conn.close()

    return jsonify({
        "total_targets": total_targets,
        "total_scanned_ports": total_scanned_ports,
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "filtered_ports": filtered_ports,
        "detected_services": detected_services,
        "detected_protocols": detected_protocols,
        "suspicious_observations": suspicious_observations,
        "audit_completion_percentage": audit_completion_pct,
        "has_demo_data": demo_count > 0,
        "port_state_distribution": port_state_dist,
        "protocol_distribution": proto_dist,
        "service_distribution": service_dist,
        "risk_severity_distribution": risk_dist,
        "recent_scans": recent_scans,
        "summary": {
            "critical_risks": next((r['count'] for r in risk_dist if r['risk_rating'] == 'Critical'), 0),
            "high_risks": next((r['count'] for r in risk_dist if r['risk_rating'] == 'High'), 0),
            "unencrypted_services_found": 3,
            "compliance_status": "Strictly Authorized Sandbox Assessment"
        }
    })

# ============================================================================
# TARGETS & AUTHORIZATION MANAGEMENT
# ============================================================================
@app.route('/api/targets', methods=['GET'])
def get_targets():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM targets ORDER BY id ASC")
    targets = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(targets)

@app.route('/api/targets', methods=['POST'])
def add_target():
    data = request.json or {}
    name = data.get('name', '').strip()
    ip_addr = data.get('ip_address', '').strip()
    owner = data.get('owner', 'RabTech Academy').strip()
    auth_ref = data.get('auth_ref', 'RAB-ETH-2026-X').strip()
    tester_name = data.get('tester_name', 'Pavan Kumar M').strip()
    testing_date = data.get('testing_date', datetime.now().strftime("%Y-%m-%d")).strip()
    approved_ports = data.get('approved_ports', '1-1000').strip()
    approved_scans = data.get('approved_scans', 'TCP SYN, UDP, Service Version, OS Detection').strip()
    environment = data.get('environment', 'Isolated Lab Sandbox (RFC1918 / Localhost)').strip()
    notes = data.get('notes', '').strip()

    # Scope validation
    is_valid, msg = is_authorized_sandbox_ip(ip_addr)
    if not is_valid:
        return jsonify({"error": msg}), 400

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db_connection()
    c = conn.cursor()
    try:
        c.execute('''
        INSERT INTO targets (name, ip_address, owner, auth_ref, tester_name, testing_date, approved_ports, approved_scans, environment, status, confirmed_at, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (name or f"Sandbox Host {ip_addr}", ip_addr, owner, auth_ref, tester_name, testing_date, approved_ports, approved_scans, environment, 'Pending Authorization', None, notes, now_str))
        target_id = c.lastrowid

        # Insert authorization record
        c.execute('''
        INSERT INTO authorization (target_id, auth_document_ref, organization, lead_auditor, scope_description, restrictions, authorized_from, authorized_to, is_active, signed_electronically, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            target_id,
            auth_ref,
            owner,
            tester_name,
            f"Authorized security assessment for sandbox target {ip_addr}.",
            "Strictly restricted to approved ports and scan types. No public IP scanning or DoS attacks.",
            now_str,
            "2026-11-15 23:59:59",
            1,
            0,
            now_str
        ))

        conn.commit()
        conn.close()
        return jsonify({"message": "Authorized target added successfully", "id": target_id}), 201
    except Exception as e:
        conn.close()
        return jsonify({"error": f"Failed to add target: {str(e)}"}), 400

@app.route('/api/targets/<int:target_id>', methods=['PUT'])
def update_target(target_id):
    data = request.json or {}
    conn = get_db_connection()
    c = conn.cursor()

    c.execute("SELECT * FROM targets WHERE id = ?", (target_id,))
    target = c.fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "Target not found"}), 404

    ip_addr = data.get('ip_address', target['ip_address']).strip()
    is_valid, msg = is_authorized_sandbox_ip(ip_addr)
    if not is_valid:
        conn.close()
        return jsonify({"error": msg}), 400

    c.execute('''
    UPDATE targets 
    SET name = ?, ip_address = ?, owner = ?, auth_ref = ?, tester_name = ?, testing_date = ?, approved_ports = ?, approved_scans = ?, environment = ?, notes = ?
    WHERE id = ?
    ''', (
        data.get('name', target['name']),
        ip_addr,
        data.get('owner', target['owner']),
        data.get('auth_ref', target['auth_ref']),
        data.get('tester_name', target['tester_name']),
        data.get('testing_date', target['testing_date']),
        data.get('approved_ports', target['approved_ports']),
        data.get('approved_scans', target['approved_scans']),
        data.get('environment', target['environment']),
        data.get('notes', target['notes']),
        target_id
    ))
    conn.commit()
    conn.close()
    return jsonify({"message": "Target updated successfully"})

@app.route('/api/targets/<int:target_id>', methods=['DELETE'])
def delete_target(target_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("DELETE FROM targets WHERE id = ?", (target_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "Target removed successfully"})

@app.route('/api/targets/<int:target_id>/confirm-authorization', methods=['POST'])
def confirm_authorization(target_id):
    """
    Explicit authorization confirmation required before enabling scan execution.
    """
    conn = get_db_connection()
    c = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    c.execute("SELECT * FROM targets WHERE id = ?", (target_id,))
    target = c.fetchone()
    if not target:
        conn.close()
        return jsonify({"error": "Target not found"}), 404

    c.execute('''
    UPDATE targets 
    SET status = 'Authorized', confirmed_at = ? 
    WHERE id = ?
    ''', (now_str, target_id))

    c.execute('''
    UPDATE authorization 
    SET signed_electronically = 1 
    WHERE target_id = ?
    ''', (target_id,))

    conn.commit()
    conn.close()
    return jsonify({"message": f"Authorization confirmed for {target['name']}", "confirmed_at": now_str})

# ============================================================================
# NMAP NETWORK SCANNING
# ============================================================================
@app.route('/api/scans/status', methods=['GET'])
def get_scan_status():
    return jsonify(SCAN_STATUS)

@app.route('/api/scans/execute', methods=['POST'])
def run_scan():
    data = request.json or {}
    target_id = data.get('target_id')
    scan_type = data.get('scan_type', 'tcp_syn')

    if not target_id:
        return jsonify({"error": "Target ID is required."}), 400

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM targets WHERE id = ?", (target_id,))
    target = c.fetchone()
    conn.close()

    if not target:
        return jsonify({"error": "Target not found."}), 404

    # Require explicit authorization confirmation
    if target['status'] != 'Authorized' or not target['confirmed_at']:
        return jsonify({
            "error": "EXECUTION BLOCKED: Target requires explicit signed authorization before scans can be initiated."
        }), 403

    # Define DB persistence callback
    def db_persistence_callback(target_id, scan_type, command_executed, start_time, end_time, duration, xml_path, xml_filename, summary, parsed_data):
        c_conn = get_db_connection()
        c_cur = c_conn.cursor()
        now_dt = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        c_cur.execute('''
        INSERT INTO scan_history (target_id, scan_type, command_executed, status, start_time, end_time, duration_seconds, raw_xml_path, summary, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (target_id, sanitize_scan_type(scan_type), command_executed, 'COMPLETED', start_time, end_time, duration, xml_path, summary, 0))
        scan_id = c_cur.lastrowid

        # Insert parsed ports
        for p in parsed_data.get('ports', []):
            c_cur.execute('''
            INSERT INTO ports (scan_id, target_id, port_number, protocol, state, service_name, service_version, product, detection_method, risk_level, recommendation, is_demo, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                scan_id, target_id, p['port_number'], p['protocol'], p['state'],
                p['service_name'], p['service_version'], p['product'], p['detection_method'],
                p['risk_level'], p['recommendation'], 0, now_dt
            ))
            port_id = c_cur.lastrowid

            # Insert service
            c_cur.execute('''
            INSERT INTO services (target_id, port_id, service_name, product, version, protocol, exposure_risk, mitigation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                target_id, port_id, p['service_name'], p['product'], p['service_version'],
                p['protocol'], p['risk_level'], p['recommendation']
            ))

        # Record XML in evidence
        ev_id = f"EV-NMAP-{scan_id:03d}"
        c_cur.execute('''
        INSERT OR REPLACE INTO evidence (evidence_id, filename, file_path, evidence_category, description, file_size, related_target_id, related_finding, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            ev_id, xml_filename, xml_path, 'Nmap XML Output',
            f"Original raw XML audit output from {command_executed}",
            os.path.getsize(xml_path) if os.path.exists(xml_path) else 0,
            target_id, f"{len(parsed_data.get('ports', []))} ports enumerated", now_dt
        ))

        c_conn.commit()
        c_conn.close()

        # Trigger auto recommendations
        auto_generate_recommendations_from_findings(target_id)
        return scan_id

    # Execute scan synchronously or in thread
    success, msg = execute_nmap_scan(
        target_id=target['id'],
        target_ip=target['ip_address'],
        scan_type=scan_type,
        evidence_dir=EVIDENCE_DIR,
        db_callback=db_persistence_callback
    )

    if not success:
        return jsonify({"error": msg}), 400

    return jsonify({
        "message": "Scan executed successfully",
        "target_ip": target['ip_address'],
        "scan_type": scan_type,
        "scan_id": SCAN_STATUS.get("current_scan_id")
    })

@app.route('/api/scans/history', methods=['GET'])
def get_scan_history():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute('''
    SELECT sh.*, t.name as target_name, t.ip_address as target_ip 
    FROM scan_history sh 
    JOIN targets t ON sh.target_id = t.id 
    ORDER BY sh.id DESC
    ''')
    history = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(history)

# ============================================================================
# PORT SCAN RESULTS & FILTERING
# ============================================================================
@app.route('/api/ports', methods=['GET'])
def get_ports():
    target_id = request.args.get('target_id')
    state = request.args.get('state')
    protocol = request.args.get('protocol')
    risk_level = request.args.get('risk_level')
    query = request.args.get('q', '').strip().lower()

    conn = get_db_connection()
    c = conn.cursor()

    sql = "SELECT p.*, t.ip_address as target_ip, t.name as target_name FROM ports p JOIN targets t ON p.target_id = t.id WHERE 1=1"
    params = []

    if target_id:
        sql += " AND p.target_id = ?"
        params.append(target_id)
    if state and state.lower() != 'all':
        sql += " AND LOWER(p.state) = ?"
        params.append(state.lower())
    if protocol and protocol.lower() != 'all':
        sql += " AND LOWER(p.protocol) = ?"
        params.append(protocol.lower())
    if risk_level and risk_level.lower() != 'all':
        sql += " AND LOWER(p.risk_level) = ?"
        params.append(risk_level.lower())
    if query:
        sql += " AND (CAST(p.port_number AS TEXT) LIKE ? OR LOWER(p.service_name) LIKE ? OR LOWER(p.product) LIKE ?)"
        q_wild = f"%{query}%"
        params.extend([q_wild, q_wild, q_wild])

    sql += " ORDER BY p.port_number ASC"
    c.execute(sql, params)
    ports = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(ports)

@app.route('/api/ports/export-csv', methods=['GET'])
def export_ports_csv():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute('''
    SELECT p.port_number, p.protocol, p.state, p.service_name, p.service_version, 
           p.product, p.detection_method, p.risk_level, p.recommendation, t.ip_address, t.name 
    FROM ports p 
    JOIN targets t ON p.target_id = t.id 
    ORDER BY p.port_number ASC
    ''')
    rows = c.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Port Number", "Protocol", "State", "Service Name", "Version",
        "Product", "Detection Method", "Risk Level", "Security Recommendation", "Target IP", "Target Name"
    ])
    for r in rows:
        writer.writerow(list(r))

    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name='NetAuditPro_Port_Scan_Audit.csv'
    )

# ============================================================================
# WIRESHARK PACKET ANALYSIS & ANOMALIES
# ============================================================================
@app.route('/api/packets/captures', methods=['GET'])
def get_packet_captures():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM packet_captures ORDER BY id DESC")
    captures = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(captures)

@app.route('/api/packets/upload', methods=['POST'])
def upload_pcap():
    if 'file' not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400

    if not allowed_file(file.filename, ALLOWED_PCAP_EXTENSIONS):
        return jsonify({"error": "Invalid format. Only .pcap, .pcapng, and .cap are permitted."}), 400

    filename = secure_filename(file.filename)
    save_path = os.path.join(UPLOADS_DIR, f"{int(time.time())}_{filename}")
    file.save(save_path)

    # Perform offline packet analysis
    try:
        results = analyze_pcap_file(save_path)
    except Exception as e:
        return jsonify({"error": f"Failed to analyze capture: {str(e)}"}), 500

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db_connection()
    c = conn.cursor()

    # Save capture record
    c.execute('''
    INSERT INTO packet_captures (filename, file_path, file_size_bytes, packet_count, capture_duration_seconds, unencrypted_protocols_found, anomalies_detected, uploaded_at, is_synthetic, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        filename, save_path, os.path.getsize(save_path),
        results['total_packets'], results['duration_seconds'],
        ", ".join(results['unencrypted_protocols']),
        len(results['anomalies']), now_str, 0, 'PROCESSED'
    ))
    capture_id = c.lastrowid

    # Save observations (limit to 100 for responsive storage)
    for obs in results['observations'][:100]:
        c.execute('''
        INSERT INTO packet_observations (capture_id, packet_number, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, tcp_flags, dns_query, http_method, http_uri, http_host, tls_sni, is_unencrypted, payload_summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            capture_id, obs['packet_number'], obs['timestamp'], obs['src_ip'], obs['dst_ip'],
            obs['src_port'], obs['dst_port'], obs['protocol'], obs['length'], obs['tcp_flags'],
            obs['dns_query'], obs['http_method'], obs['http_uri'], obs['http_host'],
            obs['tls_sni'], obs['is_unencrypted'], obs['payload_summary']
        ))

    # Save anomalies
    for a in results['anomalies']:
        c.execute('''
        INSERT OR IGNORE INTO anomalies (observation_id, capture_id, timestamp, source, destination, protocol, description, severity, evidence, recommended_action, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            a['observation_id'], capture_id, a['timestamp'], a['source'], a['destination'],
            a['protocol'], a['description'], a['severity'], a['evidence'], a['recommended_action'], 0
        ))

    # Add evidence entry
    c.execute('''
    INSERT INTO evidence (evidence_id, filename, file_path, evidence_category, description, file_size, related_finding, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        f"EV-PCAP-{capture_id:03d}", filename, save_path, 'PCAP/PCAPNG',
        f"Uploaded packet capture ({results['total_packets']} packets, {len(results['anomalies'])} anomalies)",
        os.path.getsize(save_path), f"Protocols: {', '.join(results['unencrypted_protocols'])}", now_str
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "PCAP uploaded and analyzed successfully",
        "capture_id": capture_id,
        "total_packets": results['total_packets'],
        "anomalies_detected": len(results['anomalies']),
        "unencrypted_protocols": results['unencrypted_protocols']
    })

@app.route('/api/packets/generate-synthetic', methods=['POST'])
def create_synthetic_pcap():
    """Generates synthetic lab PCAP for one-click testing of packet inspection."""
    filename = f"sample_lab_recon_{int(time.time())}.pcap"
    save_path = os.path.join(UPLOADS_DIR, filename)
    generate_synthetic_lab_pcap(save_path)

    results = analyze_pcap_file(save_path)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_db_connection()
    c = conn.cursor()

    c.execute('''
    INSERT INTO packet_captures (filename, file_path, file_size_bytes, packet_count, capture_duration_seconds, unencrypted_protocols_found, anomalies_detected, uploaded_at, is_synthetic, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        filename, save_path, os.path.getsize(save_path),
        results['total_packets'], results['duration_seconds'],
        ", ".join(results['unencrypted_protocols']),
        len(results['anomalies']), now_str, 1, 'PROCESSED'
    ))
    capture_id = c.lastrowid

    for obs in results['observations']:
        c.execute('''
        INSERT INTO packet_observations (capture_id, packet_number, timestamp, src_ip, dst_ip, src_port, dst_port, protocol, length, tcp_flags, dns_query, http_method, http_uri, http_host, tls_sni, is_unencrypted, payload_summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            capture_id, obs['packet_number'], obs['timestamp'], obs['src_ip'], obs['dst_ip'],
            obs['src_port'], obs['dst_port'], obs['protocol'], obs['length'], obs['tcp_flags'],
            obs['dns_query'], obs['http_method'], obs['http_uri'], obs['http_host'],
            obs['tls_sni'], obs['is_unencrypted'], obs['payload_summary']
        ))

    for a in results['anomalies']:
        c.execute('''
        INSERT OR IGNORE INTO anomalies (observation_id, capture_id, timestamp, source, destination, protocol, description, severity, evidence, recommended_action, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            a['observation_id'], capture_id, a['timestamp'], a['source'], a['destination'],
            a['protocol'], a['description'], a['severity'], a['evidence'], a['recommended_action'], 1
        ))

    conn.commit()
    conn.close()

    return jsonify({
        "message": "Synthetic lab capture generated and analyzed",
        "capture_id": capture_id,
        "filename": filename,
        "total_packets": results['total_packets'],
        "anomalies": len(results['anomalies'])
    })

@app.route('/api/packets/observations', methods=['GET'])
def get_packet_observations():
    capture_id = request.args.get('capture_id')
    proto = request.args.get('protocol')
    unencrypted = request.args.get('unencrypted')
    limit = int(request.args.get('limit', 100))

    conn = get_db_connection()
    c = conn.cursor()

    sql = "SELECT * FROM packet_observations WHERE 1=1"
    params = []

    if capture_id:
        sql += " AND capture_id = ?"
        params.append(capture_id)
    if proto and proto.lower() != 'all':
        sql += " AND LOWER(protocol) = ?"
        params.append(proto.lower())
    if unencrypted == '1':
        sql += " AND is_unencrypted = 1"

    sql += " ORDER BY packet_number ASC LIMIT ?"
    params.append(limit)

    c.execute(sql, params)
    obs = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(obs)

@app.route('/api/anomalies', methods=['GET'])
def get_anomalies():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM anomalies ORDER BY id DESC")
    anomalies = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(anomalies)

# ============================================================================
# RISK ASSESSMENT & RECOMMENDATIONS
# ============================================================================
@app.route('/api/risks/<int:target_id>', methods=['GET'])
def get_target_risks(target_id):
    assessment = compute_target_risk_assessment(target_id)
    if not assessment:
        return jsonify({"error": "Target not found"}), 404
    return jsonify(assessment)

@app.route('/api/recommendations', methods=['GET'])
def get_recommendations():
    target_id = request.args.get('target_id')
    conn = get_db_connection()
    c = conn.cursor()
    if target_id:
        c.execute("SELECT * FROM recommendations WHERE target_id = ? ORDER BY id ASC", (target_id,))
    else:
        c.execute("SELECT * FROM recommendations ORDER BY id ASC")
    recs = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(recs)

@app.route('/api/recommendations/<int:rec_id>/status', methods=['PUT'])
def update_recommendation_status(rec_id):
    data = request.json or {}
    new_status = data.get('status', 'Open')
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE recommendations SET status = ? WHERE id = ?", (new_status, rec_id))
    conn.commit()
    conn.close()
    return jsonify({"message": "Status updated successfully", "status": new_status})

# ============================================================================
# EVIDENCE MANAGEMENT
# ============================================================================
@app.route('/api/evidence', methods=['GET'])
def get_evidence():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM evidence ORDER BY id DESC")
    ev = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(ev)

@app.route('/api/evidence/upload', methods=['POST'])
def upload_evidence():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    file = request.files['file']
    category = request.form.get('category', 'Screenshot')
    description = request.form.get('description', 'Evidence upload')
    target_id = request.form.get('target_id')

    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400

    filename = secure_filename(file.filename)
    save_path = os.path.join(EVIDENCE_DIR, f"{int(time.time())}_{filename}")
    file.save(save_path)

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ev_id = f"EV-MAN-{int(time.time()) % 10000:04d}"

    conn = get_db_connection()
    c = conn.cursor()
    c.execute('''
    INSERT INTO evidence (evidence_id, filename, file_path, evidence_category, description, file_size, related_target_id, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        ev_id, filename, save_path, category, description,
        os.path.getsize(save_path), target_id or None, now_str
    ))
    conn.commit()
    conn.close()

    return jsonify({"message": "Evidence uploaded successfully", "evidence_id": ev_id}), 201

# ============================================================================
# PDF REPORT GENERATION & DOWNLOADS
# ============================================================================
@app.route('/api/reports/generate', methods=['POST'])
def generate_report():
    data = request.json or {}
    target_id = data.get('target_id', 1)

    try:
        pdf_path = build_pdf_report(target_id, REPORTS_DIR, EVIDENCE_DIR)
        return jsonify({
            "message": "Report generated successfully",
            "filename": os.path.basename(pdf_path),
            "file_size": os.path.getsize(pdf_path),
            "download_url": f"/reports/{os.path.basename(pdf_path)}"
        })
    except Exception as e:
        return jsonify({"error": f"Failed to generate report: {str(e)}"}), 500

@app.route('/api/reports', methods=['GET'])
def list_reports():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM reports ORDER BY id DESC")
    reports = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(reports)

@app.route('/reports/<path:filename>')
def serve_report(filename):
    return send_from_directory(REPORTS_DIR, filename, as_attachment=True)

@app.route('/evidence/<path:filename>')
def serve_evidence(filename):
    return send_from_directory(EVIDENCE_DIR, filename)

if __name__ == '__main__':
    print(f"Starting NetAudit Pro Backend API on http://127.0.0.1:5000")
    app.run(host='127.0.0.1', port=5000, debug=False)

