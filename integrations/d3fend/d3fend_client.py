"""Finds D3FEND techniques in the official D3FEND table."""
import csv
from pathlib import Path

import requests
from pydantic import BaseModel

# A fixed version, so results are repeatable
D3FEND_URL = "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.csv"
D3FEND_FILE = Path(__file__).parent / "d3fend-1.6.0.csv"


class D3FENDTechnique(BaseModel):
    """One D3FEND technique."""
    id: str
    name: str
    tactic: str
    definition: str


def get_technique(technique_id: str) -> D3FENDTechnique:
    """Find a technique by its ID, for example D3-PT."""
    # Download the table once, then reuse the local copy
    if not D3FEND_FILE.exists():
        response = requests.get(D3FEND_URL, timeout=30)
        response.raise_for_status()
        D3FEND_FILE.write_bytes(response.content)

    wanted = technique_id.strip().upper()
    with open(D3FEND_FILE, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if row["ID"].strip().upper() == wanted:
                # The name is in one of three columns, by depth
                name = (
                    row["D3FEND Technique"]
                    or row["D3FEND Technique Level 0"]
                    or row["D3FEND Technique Level 1"]
                )
                return D3FENDTechnique(
                    id=row["ID"].strip(),
                    name=name.strip(),
                    tactic=row["D3FEND Tactic"].strip(),
                    definition=row["Definition"].strip(),
                )
    raise ValueError(f"Technique ID not found in D3FEND: {technique_id}")
