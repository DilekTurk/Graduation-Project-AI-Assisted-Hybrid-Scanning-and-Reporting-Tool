from typing import Any


RISK_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}


def get_higher_risk(risk_1: str, risk_2: str) -> str:      
    risk_1 = risk_1.lower()
    risk_2 = risk_2.lower()

    if RISK_ORDER[risk_1] >= RISK_ORDER[risk_2]:
        return risk_1

    return risk_2


def aggregate_row_risks(    
    enriched_features: list[dict[str, Any]],
    ml_predictions: list[str]
) -> list[dict[str, Any]]:
    final_rows = []

    for row, ml_risk in zip(enriched_features, ml_predictions):
        rule_based_risk = row.get("risk_label", "low")

        final_risk = get_higher_risk(rule_based_risk, ml_risk)

        final_row = row.copy()
        final_row["ml_prediction"] = ml_risk
        final_row["final_risk"] = final_risk

        final_rows.append(final_row)

    return final_rows


def calculate_overall_risk(final_rows: list[dict[str, Any]]) -> str:    
    if not final_rows:
        return "unknown"

    overall = "low"

    for row in final_rows:
        overall = get_higher_risk(overall, row["final_risk"])

    return overall