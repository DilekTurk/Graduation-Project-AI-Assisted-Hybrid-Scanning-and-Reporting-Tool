from typing import Any

def parse_nikto_output(nikto_text: str) -> dict[str, Any]:     
    
    findings = []

    for line in nikto_text.splitlines():
        line = line.strip()

        if line.startswith("+") and not line.startswith("+ Target") and not line.startswith("+ Start") \
           and not line.startswith("+ End") and not line.startswith("+ Server") \
           and "items checked" not in line and "host(s) tested" not in line:
            findings.append(line)

    return {
        "finding_count": len(findings),
        "findings": findings
    }