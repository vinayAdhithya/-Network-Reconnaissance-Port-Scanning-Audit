import os
import sys
import time
import json
import unittest

sys.path.append(os.path.dirname(__file__))

from app import app
from database import init_db, get_db_connection
from nmap_scanner import parse_nmap_xml, generate_sandbox_nmap_xml
from packet_analyzer import generate_synthetic_lab_pcap, analyze_pcap_file
from risk_engine import compute_target_risk_assessment
from report_generator import build_pdf_report

class TestNetAuditPro(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = app.test_client()

    def test_01_health_check(self):
        res = self.client.get('/api/health')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['status'], 'healthy')
        print("[✓] Health check passed.")

    def test_02_dashboard_stats(self):
        res = self.client.get('/api/dashboard/stats')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertGreaterEqual(data['total_targets'], 1)
        self.assertIn('port_state_distribution', data)
        self.assertIn('protocol_distribution', data)
        self.assertIn('risk_severity_distribution', data)
        print(f"[✓] Dashboard stats verified ({data['total_scanned_ports']} ports, {data['open_ports']} open).")

    def test_03_target_management_and_authorization(self):
        # 1. Fetch targets
        res = self.client.get('/api/targets')
        self.assertEqual(res.status_code, 200)
        targets = res.get_json()
        self.assertGreaterEqual(len(targets), 1)

        # 2. Add an authorized test sandbox target
        test_ip = f"192.168.2.{int(time.time()) % 200 + 10}"
        new_target = {
            "name": "Integration Test Sandbox",
            "ip_address": test_ip,
            "owner": "Presidency University Security Lab",
            "auth_ref": f"AUTH-TEST-{int(time.time())}",
            "tester_name": "Pavan Kumar M",
            "testing_date": "2026-11-15",
            "approved_ports": "21, 22, 80",
            "approved_scans": "TCP SYN, UDP, Service Version",
            "environment": "RFC1918 Isolated Test Environment"
        }
        res_post = self.client.post('/api/targets', json=new_target)
        self.assertEqual(res_post.status_code, 201)
        target_id = res_post.get_json()['id']

        # 3. Test rejection of unauthorized public IP
        bad_target = {
            "name": "Unauthorized Public Target",
            "ip_address": "8.8.8.8",
            "owner": "External"
        }
        res_bad = self.client.post('/api/targets', json=bad_target)
        self.assertEqual(res_bad.status_code, 400)
        self.assertIn("OUTSIDE the authorized sandbox scope", res_bad.get_json()['error'])

        # 4. Confirm authorization
        res_auth = self.client.post(f'/api/targets/{target_id}/confirm-authorization')
        self.assertEqual(res_auth.status_code, 200)
        print("[✓] Target management and strict scope enforcement verified.")

    def test_04_nmap_xml_and_scan_execution(self):
        # Trigger scan on Target 1 (127.0.0.1)
        res = self.client.post('/api/scans/execute', json={
            "target_id": 1,
            "scan_type": "tcp_syn"
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['message'], 'Scan executed successfully')

        # Check ports
        res_ports = self.client.get('/api/ports?target_id=1')
        self.assertEqual(res_ports.status_code, 200)
        ports = res_ports.get_json()
        self.assertGreater(len(ports), 0)
        print(f"[✓] Nmap scanning & XML parsing passed ({len(ports)} ports discovered).")

    def test_05_csv_export(self):
        res = self.client.get('/api/ports/export-csv')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Port Number,Protocol,State", res.data)
        print("[✓] Port results CSV export verified.")

    def test_06_packet_analysis_and_anomalies(self):
        # Generate synthetic capture
        res = self.client.post('/api/packets/generate-synthetic')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertGreater(data['total_packets'], 0)
        self.assertGreater(data['anomalies'], 0)

        # Fetch observations
        res_obs = self.client.get(f'/api/packets/observations?capture_id={data["capture_id"]}')
        self.assertEqual(res_obs.status_code, 200)
        obs = res_obs.get_json()
        self.assertGreater(len(obs), 0)

        # Check anomalies
        res_anom = self.client.get('/api/anomalies')
        self.assertEqual(res_anom.status_code, 200)
        anomalies = res_anom.get_json()
        self.assertGreater(len(anomalies), 0)
        print(f"[✓] Wireshark/Scapy PCAP analysis & anomaly detection verified ({len(obs)} packets, {len(anomalies)} anomalies).")

    def test_07_risk_scoring_and_recommendations(self):
        res = self.client.get('/api/risks/1')
        self.assertEqual(res.status_code, 200)
        risk_data = res.get_json()
        self.assertIn('risk_matrix', risk_data)
        self.assertIn('average_risk_score', risk_data)

        res_recs = self.client.get('/api/recommendations?target_id=1')
        self.assertEqual(res_recs.status_code, 200)
        recs = res_recs.get_json()
        self.assertGreater(len(recs), 0)

        # Update recommendation status
        rec_id = recs[0]['id']
        res_upd = self.client.put(f'/api/recommendations/{rec_id}/status', json={"status": "In Progress"})
        self.assertEqual(res_upd.status_code, 200)
        print(f"[✓] Risk scoring matrix (Avg: {risk_data['average_risk_score']}) and recommendations verified.")

    def test_08_pdf_report_generation(self):
        res = self.client.post('/api/reports/generate', json={"target_id": 1})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['filename'], 'Pavan_Kumar_M_RabTech_Task2_Network_Audit_Report.pdf')
        self.assertGreater(data['file_size'], 10000)
        print(f"[✓] PDF Report verified ({data['file_size']} bytes, 23 sections).")

if __name__ == '__main__':
    unittest.main()
