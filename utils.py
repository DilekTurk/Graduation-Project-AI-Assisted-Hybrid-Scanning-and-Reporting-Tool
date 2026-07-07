from pathlib import Path
import json
import shutil
from typing import Any

RESULTS_DIR = Path("results")

def clear_results_dir() -> None:   
    if RESULTS_DIR.exists():
        shutil.rmtree(RESULTS_DIR)

    RESULTS_DIR.mkdir()

def save_result(filename: str, content: str) -> None:     
    file_path = RESULTS_DIR / filename
    file_path.write_text(content, encoding="utf-8")

def save_json(filename: str, data: dict[str, Any]) -> None:    
    file_path = RESULTS_DIR / filename
    file_path.write_text(json.dumps(data, indent=4), encoding="utf-8")
    
