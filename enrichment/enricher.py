from typing import Any


SERVICE_RISK_DATA = {
    "ftp": {"cvss_score": 7.5, "exploit_available": 1},
    "ssh": {"cvss_score": 5.3, "exploit_available": 0},
    "telnet": {"cvss_score": 9.0, "exploit_available": 1},
    "smtp": {"cvss_score": 6.5, "exploit_available": 0},
    "domain": {"cvss_score": 5.0, "exploit_available": 0},
    "http": {"cvss_score": 5.3, "exploit_available": 0},
    "mysql": {"cvss_score": 8.0, "exploit_available": 1},
    "postgresql": {"cvss_score": 7.5, "exploit_available": 1},
    "vnc": {"cvss_score": 8.5, "exploit_available": 1},
    "nfs": {"cvss_score": 7.0, "exploit_available": 1},
    "microsoft-ds": {"cvss_score": 8.8, "exploit_available": 1},
    "netbios-ssn": {"cvss_score": 7.5, "exploit_available": 1},
    "rpcbind": {"cvss_score": 6.5, "exploit_available": 0},
    "x11": {"cvss_score": 7.0, "exploit_available": 1},
    "irc": {"cvss_score": 6.5, "exploit_available": 0},
    "ajp13": {"cvss_score": 7.5, "exploit_available": 1},
}


WEB_FINDING_RISK_DATA = {
    "admin_panel_exposure": {"cvss_score": 8.0, "exploit_available": 1},
    "dangerous_http_method": {"cvss_score": 7.5, "exploit_available": 1},
    "sensitive_file_exposure": {"cvss_score": 7.0, "exploit_available": 0},
    "directory_indexing": {"cvss_score": 5.3, "exploit_available": 0},
    "robots_txt_exposure": {"cvss_score": 4.0, "exploit_available": 0},
    "missing_security_header": {"cvss_score": 4.3, "exploit_available": 0},
    "information_disclosure": {"cvss_score": 5.0, "exploit_available": 0},
    "default_file_or_page": {"cvss_score": 5.3, "exploit_available": 0},
    "uncommon_header": {"cvss_score": 3.1, "exploit_available": 0},
    "generic_web_finding": {"cvss_score": 4.0, "exploit_available": 0},
}


def assign_risk_label(cvss_score: float, exploit_available: int) -> str:     
    if cvss_score >= 9.0:
        return "critical"

    if cvss_score >= 7.0:
        return "high"

    if cvss_score >= 4.0:
        if exploit_available == 1:
            return "high"
        return "medium"

    return "low"


def enrich_feature_row(row: dict[str, Any]) -> dict[str, Any]:      
    enriched_row = row.copy()

    source = row.get("source")
    service = str(row.get("service", "")).lower()
    finding_type = row.get("finding_type")

    if source == "nmap":
        risk_data = SERVICE_RISK_DATA.get(
            service,
            {"cvss_score": 4.0, "exploit_available": 0}
        )

    elif source == "nikto":
        risk_data = WEB_FINDING_RISK_DATA.get(
            finding_type,
            {"cvss_score": 4.0, "exploit_available": 0}
        )

    else:
        risk_data = {"cvss_score": 4.0, "exploit_available": 0}

    cvss_score = risk_data["cvss_score"]
    exploit_available = risk_data["exploit_available"]

    enriched_row["cvss_score"] = cvss_score
    enriched_row["exploit_available"] = exploit_available
    enriched_row["risk_label"] = assign_risk_label(cvss_score, exploit_available)

    return enriched_row


def enrich_features(feature_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:    
    return [enrich_feature_row(row) for row in feature_rows]