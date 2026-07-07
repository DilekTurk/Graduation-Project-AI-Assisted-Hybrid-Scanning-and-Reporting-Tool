import re
from typing import Any

def parse_nmap_output(nmap_text: str) -> dict[str, Any]:    
    
    port_pattern = re.compile(r"^(\d+)/tcp\s+open\s+([\w\-\?]+)", re.MULTILINE)

    open_ports = []
    for match in port_pattern.finditer(nmap_text):
        port = int(match.group(1))
        service = match.group(2)
        open_ports.append({
            "port": port,
            "service": service
        })

    return {
        "open_port_count": len(open_ports),
        "open_ports": open_ports
    }