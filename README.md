# 🕵️ CyberJane — AI Cyber Detective & DFIR Triage Engine

**CyberJane** is an AI-assisted Digital Forensics & Incident Response (DFIR) triage tool that correlates multi-source host and network telemetry, enriches Indicators of Compromise (IoCs) via the VirusTotal v3 API, and reconstructs chronological intrusion timelines mapped to **MITRE ATT&CK**.

### Key Capabilities
- **Multi-Artifact Correlation:** Parses Linux `auth.log`, user `.bash_history`, and Wireshark/Zeek network flow CSVs to surface brute-force bursts, suspicious staging commands, persistence mechanisms, and anomalous outbound transfers.
- **Automated Threat Enrichment:** Queries VirusTotal v3 to score external IPs and identify malicious ASNs.
- **Indirect Prompt-Injection Defense:** Attackers frequently embed prompt injections inside SSH usernames, HTTP User-Agents, or filenames to blind AI SOC analysts. CyberJane isolates all untrusted telemetry inside `<untrusted_evidence>` boundaries with strict system-level separation.
- **Interactive Investigation UI:** Built with Streamlit for rapid evidence triage and one-click Markdown case report export.

### Quickstart
```bash
git clone https://github.com
cd CyberJane
pip install -r requirements.txt
streamlit run app.py
```
