from scanner.nmap_scanner import run_nmap_scan
from scanner.nikto_scanner import run_nikto_scan
from parser.nmap_parser import parse_nmap_output
from parser.nikto_parser import parse_nikto_output
from features.feature_extractor import extract_features
from enrichment.enricher import enrich_features
from ml.ml_predictor import predict_ml_risks
from aggregator.risk_aggregator import (
    aggregate_row_risks,
    calculate_overall_risk
)
from reporting.recommendation_engine import get_recommendation
from reporting.pdf_report import generate_pdf_report
from database.db_manager import save_report_to_database
from utils import save_json, save_result, clear_results_dir

WEB_PORTS = {80, 443, 3000, 8080, 8180}


def get_detected_web_ports(parsed_nmap: dict) -> list[int]:
    web_ports = []

    for port_info in parsed_nmap.get("open_ports"):
        port = port_info["port"]
        service = port_info["service"].lower()

        if port in WEB_PORTS or service in ["http", "https", "http-proxy"]:
            web_ports.append(port)

    return web_ports


def is_host_down(nmap_result: str) -> bool:
    nmap_result_lower = nmap_result.lower()

    return (
        "host seems down" in nmap_result_lower
        or "0 hosts up" in nmap_result_lower
    )


def run_scan(
    target: str,
    scan_type: str,
    status_callback=None,
    cancel_check=None,
    process_callback=None
) -> dict:

    def update_status(message: str) -> None:
        if status_callback:
            status_callback(message)

    clear_results_dir()

    parsed_nikto = None
    nmap_result = ""

    update_status("Running Nmap scan...")

    nmap_process = run_nmap_scan(target)

    if nmap_process is None:
        raise Exception("Nmap not found.")

    if process_callback:
        process_callback(nmap_process)

    stdout, stderr = nmap_process.communicate()

    if cancel_check and cancel_check():
        raise Exception("Scan cancelled.")

    nmap_result = stdout

    save_result("nmap_result.txt", nmap_result)

    parsed_nmap = parse_nmap_output(nmap_result)
    save_json("nmap_result.json", parsed_nmap)

    update_status("Nmap scan completed.")

    if scan_type in ["web", "full"]:

        web_ports = get_detected_web_ports(parsed_nmap)

        parsed_nikto = {
            "finding_count": 0,
            "findings": []
        }

        if web_ports:

            for port in web_ports:

                update_status(
                    f"Running Nikto scan on {target}:{port}..."
                )

                nikto_process = run_nikto_scan(target, port)

                if nikto_process is None:
                    raise Exception("Nikto not found.")

                if process_callback:
                    process_callback(nikto_process)

                stdout, stderr = nikto_process.communicate()

                if cancel_check and cancel_check():
                    raise Exception("Scan cancelled.")
                
                nikto_result = stdout

                save_result(
                    f"nikto_result_{port}.txt",
                    nikto_result
                )

                parsed_port_nikto = parse_nikto_output(
                    nikto_result
                )

                for finding in parsed_port_nikto["findings"]:
                    parsed_nikto["findings"].append({
                        "port": port,
                        "service": "http",
                        "finding": finding
                    })

            parsed_nikto["finding_count"] = len(
                parsed_nikto["findings"]
            )

            save_json("nikto_result.json", parsed_nikto)

            update_status("Nikto scan completed.")

    no_open_ports = len(parsed_nmap.get("open_ports")) == 0

    no_web_findings = (
        parsed_nikto is None
        or len(parsed_nikto.get("findings")) == 0
    )

    if no_open_ports and no_web_findings:

        if is_host_down(nmap_result):

            risk_level = "UNKNOWN"

            report_message = (
                "The target host appears to be down or unreachable."
            )

        else:

            risk_level = "LOW"

            report_message = (
                "No open ports or web vulnerabilities detected."
            )

        pdf_output_path = "results/latest_report.pdf"

        generate_pdf_report(
            target_ip=target,
            scan_type=scan_type,
            overall_risk=risk_level,
            findings=[],
            output_path=pdf_output_path,
            no_findings_message=report_message
        )

        report_id = save_report_to_database(
            target_ip=target,
            scan_type=scan_type,
            final_risk=risk_level,
            findings=[],
            pdf_path=pdf_output_path
        )

        update_status("Analysis completed.")

        return {
            "success": True,
            "risk": risk_level,
            "report_id": report_id
        }

    update_status("Extracting features...")

    feature_rows = extract_features(
        parsed_nmap,
        parsed_nikto,
        scan_type
    )

    save_json("features.json", {"features": feature_rows})

    update_status("Enriching findings...")

    enriched_features = enrich_features(feature_rows)

    save_json(
        "enriched_features.json",
        {"features": enriched_features}
    )

    update_status("Running ML prediction...")

    ml_predictions = predict_ml_risks(enriched_features)

    final_rows = aggregate_row_risks(
        enriched_features,
        ml_predictions
    )

    for row in final_rows:
        row["recommendation"] = get_recommendation(row)

    overall_risk = calculate_overall_risk(final_rows)

    save_json("final_results.json", {
        "overall_risk": overall_risk,
        "findings": final_rows
    })

    update_status("Generating PDF report...")

    pdf_output_path = "results/latest_report.pdf"

    generate_pdf_report(
        target_ip=target,
        scan_type=scan_type,
        overall_risk=overall_risk,
        findings=final_rows,
        output_path=pdf_output_path
    )

    report_id = save_report_to_database(
        target_ip=target,
        scan_type=scan_type,
        final_risk=overall_risk,
        findings=final_rows,
        pdf_path=pdf_output_path
    )

    update_status("Analysis completed.")

    return {
        "success": True,
        "risk": overall_risk,
        "report_id": report_id
    }