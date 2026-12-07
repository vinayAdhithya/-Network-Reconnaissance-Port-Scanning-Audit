# NetAudit Pro: Network Reconnaissance & Port Scanning Audit

**RabTech Academy — Cybersecurity & Ethical Hacking Internship**  
*Task 2 Deliverable: Comprehensive Network Security Assessment Dashboard & Audit Platform*

---

## 1. Project & Academic Metadata

| Property | Details |
| :--- | :--- |
| **Project Title** | Network Reconnaissance & Port Scanning Audit |
| **Student Name** | Pavan Kumar M |
| **College / University** | Presidency University, Bengaluru |
| **Degree Program** | B.Tech Computer Science and Engineering |
| **Internship Organization** | RabTech Academy |
| **Internship Domain** | Cybersecurity & Ethical Hacking |
| **Batch** | November 2026 |
| **Assessment Duration** | One-day focused security assessment |
| **Audit Standards** | NIST SP 800-115, RFC 1918 Private Network Bounds |
| **Application Name** | NetAudit Pro (v2.4) |

---

## 2. Executive Overview & Objectives

**NetAudit Pro** is a security auditing and reconnaissance platform engineered to conduct and document non-intrusive ethical network reconnaissance, port scanning, service version fingerprinting, Wireshark packet capture dissection, rule-based traffic anomaly detection, quantitative risk scoring, and automated formal PDF audit report generation.

### Core Audit Activities Implemented:
1. **Authorized Target Identification:** Strict RFC1918 / 127.0.0.1 sandbox scoping.
2. **TCP SYN Scanning:** Half-open port discovery using Nmap (`-sS -p 1-1000`).
3. **UDP Port Scanning:** Stateless service discovery using Nmap (`-sU --top-ports 100`).
4. **Service Version Detection:** Software fingerprinting using Nmap (`-sV`).
5. **Operating System Detection:** TCP/IP stack fingerprinting using Nmap (`-O`).
6. **Open Port Inventory:** Multi-attribute interactive port registry with CSV export.
7. **Running Service Enumeration:** Product, version, and protocol enumeration.
8. **Wireshark Packet Analysis:** Offline `.pcap` and `.pcapng` packet dissection via Scapy.
9. **Unencrypted Protocol Identification:** Detection of Telnet (23), FTP (21), and HTTP (80).
10. **Network Anomaly Detection:** Rule-based heuristics for port sweeps, malformed TCP flags, and cleartext payloads.
11. **Quantitative Risk Scoring:** Objective scoring using `Risk Score = Likelihood (1–5) × Impact (1–5)`.
12. **Network Topology Visualization:** Dynamic Mermaid.js interactive architecture flow diagrams with SVG export.
13. **Actionable Security Recommendations:** Prioritized remediation roadmap linked directly to audit findings.
14. **Evidence Locker:** Forensic retention of Nmap XML scans, Wireshark captures, and screenshot artifacts.
15. **Professional PDF Report Generation:** 23-section formal ReportLab PDF (`Pavan_Kumar_M_RabTech_Task2_Network_Audit_Report.pdf`).

---

## 3. Strict Ethical Scope & Boundary Rules

In adherence to ethical hacking codes of conduct and RabTech Academy mandates:
- **Zero Public IP Scanning:** Public Internet addresses and external CIDRs are blocked at the API boundary.
- **RFC1918 & Localhost Isolation Only:** Only `127.0.0.1` and private RFC1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are authorized.
- **Mandatory Signed Authorization:** Scan execution buttons remain locked until the operator electronically signs the authorization mandate.
- **Non-Destructive Scanning:** No Denial of Service (DoS), memory corruption, or destructive exploits.
- **Sensitive Payload Masking:** Credential extraction in packet captures is sanitized. Demonstrations use synthetic lab tokens exclusively.

---

## 4. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 18, Vite 6, Tailwind CSS 3, JavaScript (ES2022), Lucide React |
| **Backend API** | Python 3.14 / 3.11+, Flask 3.1, Flask-CORS, RESTful Architecture |
| **Security Engines** | Nmap Subprocess Wrapper, Scapy 2.8 Offline Packet Dissector, Python Socket Probe |
| **Database** | SQLite 3 (Foreign keys, Indexes, Multi-Table Schemas) |
| **Visualizations** | Recharts (Donut, Bar, Radial), Mermaid.js (Topology Graph) |
| **Reporting** | ReportLab 5 (Two-pass `NumberedCanvas`), Matplotlib (Embedded charts) |

---

## 5. Project Directory Structure

```
NetAudit-Pro/
├── backend/
│   ├── app.py                   # Flask REST API endpoints & static file routers
│   ├── database.py              # SQLite schema migrations & seed baseline data
│   ├── models.py                # Scope validation & risk formulas
│   ├── nmap_scanner.py          # Safe subprocess scanner & Nmap XML parser
│   ├── packet_analyzer.py       # Scapy offline PCAP dissector & synthetic generator
│   ├── risk_engine.py           # 5x5 Matrix scoring & recommendation synthesizer
│   ├── report_generator.py      # 23-section ReportLab PDF builder with NumberedCanvas
│   ├── netaudit.db              # SQLite persistence database
│   └── uploads/                 # Storage for uploaded/synthetic .pcap files
├── evidence/                    # Forensic Nmap XML outputs and screenshots
├── reports/                     # Output destination for generated audit PDFs
├── frontend/
│   ├── index.html
│   ├── vite.config.js           # Vite dev server & backend API proxy
│   ├── tailwind.config.js       # Dark navy / cyan cyber palette
│   ├── package.json
│   └── src/
│       ├── main.jsx
│       ├── App.jsx              # Core UI orchestration & navigation
│       ├── components/          # Sidebar, Header, MetricCard, Badges, DemoNotice
│       ├── pages/               # 11 Dedicated full-featured audit views
│       ├── charts/              # Recharts distribution charts
│       ├── diagrams/            # Mermaid.js topology viewer with SVG export
│       ├── modules/             # API client & cybersecurity constants
│       └── styles/              # Tailwind CSS directives & cyber glow effects
├── requirements.txt             # Python backend dependencies
└── README.md                    # Detailed documentation & execution manual
```

---

## 6. Installation & Execution Guide

### Prerequisites
- Node.js (v18+) & pnpm or npm
- Python (v3.10+) with `uv` or standard Python `pip`
- *Optional:* Nmap installed in system PATH (NetAudit Pro includes a high-fidelity native Python Sandbox Prober for standalone execution)

### Step 1: Backend Setup
1. Open a terminal in the project directory:
   ```bash
   cd NetAudit-Pro/backend
   ```
2. Install Python dependencies:
   ```bash
   pip install -r ../requirements.txt
   ```
   *(Or using uv: `uv pip install -r ../requirements.txt`)*
3. Initialize the database:
   ```bash
   python database.py
   ```
4. Start the Flask backend server:
   ```bash
   python app.py
   ```
   *The REST API will launch on `http://127.0.0.1:5000`.*

### Step 2: Frontend Setup
1. In a second terminal, navigate to the frontend directory:
   ```bash
   cd NetAudit-Pro/frontend
   ```
2. Install Node dependencies:
   ```bash
   pnpm install
   # Or: npm install
   ```
3. Start the Vite development server:
   ```bash
   pnpm run dev
   # Or: npm run dev
   ```
   *The NetAudit Pro interface will launch on `http://127.0.0.1:5173`.*

---

## 7. Operational Workflow

1. **Scope & Authorization:**
   - Navigate to **Scope & Authorization**.
   - Review authorized targets (e.g. `127.0.0.1` or `192.168.56.101`).
   - Click **Sign Auth** and check the affirmation box to unlock active scanning.
2. **Nmap Network Scanning:**
   - Select scan profile: **TCP SYN**, **UDP**, **Service Version**, or **OS Detection**.
   - Click **Start Scan**. Observe real-time progress, subprocess execution, and XML evidence generation.
3. **Port Exposure Review:**
   - Explore the **Port Results** table. Filter by Open, Closed, Filtered, TCP, UDP, or Risk Level.
   - Click **Export CSV** to download `NetAuditPro_Port_Scan_Audit.csv`.
4. **Wireshark Packet Analysis:**
   - Navigate to **Wireshark Analysis**.
   - Click **Load Synthetic Lab Capture** for immediate analysis or upload an existing `.pcap`/`.pcapng` file.
   - Review protocol breakdown, masked credentials, and unencrypted transmission banners.
5. **Network Anomaly Detection:**
   - Review rule-based anomaly logs (SYN bursts, malformed flags, cleartext protocols).
6. **Network Topology:**
   - Inspect the interactive Mermaid.js diagram and export to SVG.
7. **Risk Assessment:**
   - View the 5x5 Likelihood × Impact Risk Heatmap and review detailed asset risk cards.
8. **Security Recommendations:**
   - Update mitigation status (Open → In Progress → Implemented).
9. **Formal Audit PDF Generation:**
   - Navigate to **Audit PDF Report** or click **Export Audit PDF** in the top navigation.
   - Click **Generate Formal PDF**. Download `Pavan_Kumar_M_RabTech_Task2_Network_Audit_Report.pdf`.

---

## 8. PDF Report Structure (23 Complete Sections)

1. **Cover Page:** Title, Student Metadata, Institution, Organization, Classification.
2. **Student Information:** Pavan Kumar M, Presidency University, B.Tech CSE.
3. **Internship Information:** RabTech Academy, Nov 2026 Batch, Cybersecurity Domain.
4. **Executive Summary:** Quantified findings, open port totals, critical risk summaries.
5. **Audit Objectives:** Scope targets, non-intrusive discovery goals.
6. **Authorization and Scope:** Signed mandate references, RFC1918 rules.
7. **Target Environment:** Sandbox specs, IP addresses, port ranges.
8. **Testing Methodology:** NIST SP 800-115 testing framework.
9. **TCP SYN Scan Results:** `nmap -sS -p 1-1000` execution logs.
10. **UDP Scan Results:** `nmap -sU --top-ports 100` execution logs.
11. **Service Version Detection:** `nmap -sV` product & version inventory.
12. **OS Detection Results:** `nmap -O` stack fingerprinting results.
13. **Open Port Inventory:** Comprehensive tabular port registry.
14. **Running Service Analysis:** Service exposure risks and mitigations.
15. **Wireshark Methodology:** Offline packet dissection approach.
16. **Packet Analysis:** Frame headers, flags, DNS, and HTTP metadata.
17. **Unencrypted Protocol Observations:** Plaintext Telnet, FTP, and HTTP risks.
18. **Network Anomaly Observations:** Heuristic anomaly observations and evidence.
19. **Risk Assessment:** 5x5 Likelihood × Impact matrix & embedded Matplotlib chart.
20. **Security Recommendations:** Prioritized remediation roadmap.
21. **Nmap Evidence:** XML raw output references.
22. **Wireshark Screenshots:** Packet capture flow documentation.
23. **Conclusion & Formal Sign-Off:** Auditor & Academic Review Board signatures.

---

## 9. Academic Disclaimer

*This application and its reports were developed solely for academic and educational evaluation within the RabTech Academy Cybersecurity & Ethical Hacking Internship. All security reconnaissance activities must be conducted strictly within authorized sandbox environments.*

