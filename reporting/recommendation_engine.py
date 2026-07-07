from typing import Any


def get_recommendation(row: dict[str, Any]) -> str:       
    port = row.get("port")
    service = str(row.get("service", "")).lower()
    finding_type = row.get("finding_type")

    if service == "telnet" or port == 23:
        return "Disable Telnet and use SSH instead."

    if service == "ftp" or port == 21:
        return "Disable FTP or restrict it with secure authentication and network rules."

    if service in ["mysql", "postgresql"]:
        return "Restrict database access to trusted hosts only."

    if service == "vnc":
        return "Restrict VNC access and enforce strong authentication."

    if finding_type == "admin_panel_exposure":
        return "Restrict admin panel access and protect it with strong authentication."

    if finding_type == "directory_indexing":
        return "Disable directory listing on the web server."

    if finding_type == "dangerous_http_method":
        return "Disable dangerous HTTP methods such as PUT, DELETE, and TRACE."

    if finding_type == "sensitive_file_exposure":
        return "Remove sensitive files from public web directories."

    if finding_type == "missing_security_header":
        return "Add missing security headers such as X-Frame-Options and Content-Security-Policy."

    if finding_type == "robots_txt_exposure":
        return "Review robots.txt and avoid exposing sensitive paths."

    if finding_type == "information_disclosure":
        return "Reduce information disclosure by hiding server details and unnecessary headers."

    if finding_type == "default_file_or_page":
        return "Remove default files, example pages, and unused documentation."

    return "Review this finding manually and apply least-privilege security controls."