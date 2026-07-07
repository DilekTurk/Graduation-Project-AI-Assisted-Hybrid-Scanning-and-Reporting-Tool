import sqlite3
from pathlib import Path
from datetime import datetime
from typing import Any

DB_DIR = Path("database")
DB_PATH = DB_DIR / "reports.db"


def initialize_database() -> None:
    DB_DIR.mkdir(exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            final_risk TEXT NOT NULL,
            total_findings INTEGER NOT NULL,
            critical_count INTEGER NOT NULL,
            high_count INTEGER NOT NULL,
            medium_count INTEGER NOT NULL,
            low_count INTEGER NOT NULL,
            pdf_data BLOB NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def calculate_risk_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for finding in findings:
        risk = str(finding.get("final_risk", "low")).lower()

        if risk in counts:
            counts[risk] += 1

    return counts


def save_report_to_database(
    target_ip: str,
    scan_type: str,
    final_risk: str,
    findings: list[dict[str, Any]],
    pdf_path: str
) -> int:
    initialize_database()

    counts = calculate_risk_counts(findings)

    with open(pdf_path, "rb") as file:
        pdf_data = file.read()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO reports (
            target_ip,
            scan_type,
            scan_date,
            final_risk,
            total_findings,
            critical_count,
            high_count,
            medium_count,
            low_count,
            pdf_data
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        target_ip,
        scan_type,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        final_risk.upper(),
        len(findings),
        counts["critical"],
        counts["high"],
        counts["medium"],
        counts["low"],
        pdf_data
    ))

    report_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return report_id

def get_all_reports() -> list[tuple]:
    initialize_database()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            target_ip,
            scan_type,
            scan_date,
            final_risk,
            total_findings,
            critical_count,
            high_count,
            medium_count,
            low_count
        FROM reports
        ORDER BY id DESC
    """)

    reports = cursor.fetchall()

    connection.close()

    return reports


def delete_report(report_id: int) -> bool:
    initialize_database()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM reports WHERE id = ?",
        (report_id,)
    )

    deleted = cursor.rowcount > 0

    connection.commit()
    connection.close()

    return deleted

def export_report_pdf(report_id: int, output_path: str) -> bool:
    initialize_database()

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute(
        "SELECT pdf_data FROM reports WHERE id = ?",
        (report_id,)
    )

    result = cursor.fetchone()

    connection.close()

    if result is None:
        return False

    pdf_data = result[0]

    with open(output_path, "wb") as file:
        file.write(pdf_data)

    return True