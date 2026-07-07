from typing import Any

def classify_nikto_finding(finding: str) -> str:     
    finding_lower = finding.lower()

    if "directory indexing" in finding_lower or "browsable" in finding_lower:
        return "directory_indexing"

    if "robots.txt" in finding_lower:
        return "robots_txt_exposure"

    if "phpinfo" in finding_lower:
        return "sensitive_file_exposure"

    if "phpmyadmin" in finding_lower:
        return "admin_panel_exposure"

    if "x-frame-options" in finding_lower:
        return "missing_security_header"

    if "etag" in finding_lower or "leaks inodes" in finding_lower:
        return "information_disclosure"

    if "http trace" in finding_lower or "trace method" in finding_lower:
        return "dangerous_http_method"

    if "put" in finding_lower or "delete" in finding_lower:
        return "dangerous_http_method"

    if "default" in finding_lower:
        return "default_file_or_page"

    if "uncommon header" in finding_lower:
        return "uncommon_header"

    return "generic_web_finding"

def extract_features(     
    parsed_nmap: dict[str, Any],
    parsed_nikto: dict[str, Any] | None,
    scan_type: str
) -> list[dict[str, Any]]:
    

    feature_rows = []

    # Nmap features
    if scan_type in ["network", "full"]:
        for port_info in parsed_nmap.get("open_ports"):
            feature_rows.append({
                "scan_type": "network",
                "port": port_info["port"],
                "service": port_info["service"],
                "finding_type": "open_service",
                "source": "nmap"
            })

    # Nikto features
    if scan_type in ["web", "full"] and parsed_nikto is not None:
        for finding_info in parsed_nikto.get("findings", []):
            raw_finding = finding_info["finding"]

            feature_rows.append({
                "scan_type": "web",
                "port": finding_info["port"],
                "service": finding_info["service"],
                "finding_type": classify_nikto_finding(raw_finding),
                "source": "nikto",
                "raw_finding": raw_finding
            })

    return feature_rows