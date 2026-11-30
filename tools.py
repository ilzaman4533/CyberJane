import ipaddress
import re
import requests

def is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved)
    except ValueError:
        return False

def build_forensic_toolkit(evidence_store: dict[str, str], vt_api_key: str = ""):
    """Creates bound forensic tools that operate dynamically over any uploaded evidence files."""

    def list_evidence_files() -> dict:
        """List all uploaded evidence filenames and their line/character counts."""
        return {
            name: {"lines": len(content.splitlines()), "chars": len(content)}
            for name, content in evidence_store.items()
        }

    def search_evidence(regex_pattern: str, max_matches: int = 40) -> list[dict]:
        """Search across all evidence files using a case-insensitive regex pattern."""
        matches = []
        try:
            compiled = re.compile(regex_pattern, re.IGNORECASE)
        except re.error as err:
            return [{"error": f"Invalid regex: {err}"}]

        for filename, content in evidence_store.items():
            for line_num, line in enumerate(content.splitlines(), 1):
                if compiled.search(line):
                    matches.append({
                        "file": filename,
                        "line": line_num,
                        "content": line.strip()[:300],
                    })
                    if len(matches) >= max_matches:
                        return matches
        return matches

    def read_file_slice(filename: str, start_line: int = 1, num_lines: int = 60) -> str:
        """Read a specific window of lines from an evidence file for surrounding context."""
        if filename not in evidence_store:
            return f"File '{filename}' not found."
        lines = evidence_store[filename].splitlines()
        start_idx = max(0, start_line - 1)
        end_idx = min(len(lines), start_idx + min(num_lines, 120))
        numbered = [f"{i+1}: {lines[i]}" for i in range(start_idx, end_idx)]
        return "\n".join(numbered)

    def extract_all_iocs() -> dict:
        """Automatically scan all uploaded files for public IPs, URLs, domains, and SHA256/MD5 hashes."""
        ips, urls, hashes = set(), set(), set()
        ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        url_re = re.compile(r"https?://[^\s\"'<>]+")
        hash_re = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{32}\b")

        for content in evidence_store.values():
            for ip in ip_re.findall(content):
                if is_public_ip(ip):
                    ips.add(ip)
            urls.update(url_re.findall(content))
            hashes.update(hash_re.findall(content))

        return {
            "public_ips": sorted(ips)[:30],
            "urls": sorted(urls)[:30],
            "file_hashes": sorted(hashes)[:30],
        }

    def lookup_virustotal(indicator: str, indicator_type: str = "ip") -> dict:
        """Query VirusTotal v3 for threat intelligence on an 'ip', 'domain', or 'hash'."""
        if not vt_api_key:
            return {"indicator": indicator, "status": "Skipped (No VirusTotal API key provided)"}

        endpoint_map = {
            "ip": f"https://virustotal.com{indicator}",
            "domain": f"https://virustotal.com{indicator}",
            "hash": f"https://virustotal.com{indicator}",
        }
        url = endpoint_map.get(indicator_type.lower())
        if not url:
            return {"error": "indicator_type must be 'ip', 'domain', or 'hash'"}

        try:
            resp = requests.get(url, headers={"x-apikey": vt_api_key}, timeout=8)
            if resp.status_code != 200:
                return {"indicator": indicator, "http_status": resp.status_code}
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "indicator": indicator,
                "malicious_votes": stats.get("malicious", 0),
                "suspicious_votes": stats.get("suspicious", 0),
                "as_owner": attrs.get("as_owner", "N/A"),
                "country": attrs.get("country", "N/A"),
                "tags": attrs.get("tags", [])[:5],
            }
        except requests.RequestException as exc:
            return {"indicator": indicator, "error": str(exc)}

    return [
        list_evidence_files,
        search_evidence,
        read_file_slice,
        extract_all_iocs,
        lookup_virustotal,
    ]
