"""The library of defense implementations: defenses that passed their
Caldera test, as Caldera abilities of the BLOCKPILE plugin.

For a defense that passed, add_to_library writes:
  data/payloads/<id>-defense.sh, -success_check.sh, -rollback.sh
  data/abilities/blockpile-defense/<uuid>.yml   one ability per script
  data/library.json                              the index of the library
The ids are fixed for each D3FEND id, so a defense that passes again
replaces its older version instead of adding a copy.
"""
import json
import shlex
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import yaml

from agents.analyzer import reports
from agents.analyzer.models import AnalysisResult

LIBRARY_DIR = reports.REPO_ROOT / "data"
ABILITY_TACTIC = "blockpile-defense"
SCRIPTS = {"defense": "defense", "success_check": "success check",
           "rollback": "rollback"}
_NAMESPACE = uuid.UUID("6f1c1d7e-2b8a-4f43-9d2e-b10c4b11e000")


def ability_id(technique_id: str, kind: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, f"{technique_id.upper()}:{kind}"))


def _command(payload: str, params: dict[str, str]) -> str:
    values = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in params.items())
    return f"chmod +x {payload}; {values + ' ' if values else ''}./{payload}"


def add_to_library(result: AnalysisResult,
                   output_dir: Optional[Path] = None,
                   library_dir: Optional[Path] = None) -> list[Path]:
    """Copy the scripts that passed into the library. Returns the files."""
    output_dir = output_dir or reports.OUTPUT_DIR
    library_dir = library_dir or LIBRARY_DIR
    tid = result.defense_id.upper()
    source = output_dir / tid
    plan = reports._read_json(source / "plan.json")
    params = result.defense_params

    payloads = library_dir / "payloads"
    abilities = library_dir / "abilities" / ABILITY_TACTIC
    payloads.mkdir(parents=True, exist_ok=True)
    abilities.mkdir(parents=True, exist_ok=True)
    written, ids = [], {}
    for kind, label in SCRIPTS.items():
        script = source / f"{kind}.sh"
        if not script.exists() or not script.read_text(encoding="utf-8").strip():
            continue   # for example no rollback: not reversible
        payload = f"{tid.lower()}-{kind}.sh"
        (payloads / payload).write_text(script.read_text(encoding="utf-8"),
                                        encoding="utf-8")
        ids[kind] = ability_id(tid, kind)
        ability = [{
            "id": ids[kind],
            "name": f"BLOCKPILE {tid} {label}",
            "description": (plan.get("goal") or plan.get("success_check")
                            or f"{tid} {label}") if kind == "defense"
            else plan.get(kind, f"{tid} {label}"),
            "tactic": ABILITY_TACTIC,
            "technique": {"attack_id": tid,
                          "name": plan.get("technique", tid)},
            "privilege": "Elevated",
            "platforms": {"linux": {"sh": {
                "command": _command(payload, params),
                "payloads": [payload]}}},
        }]
        path = abilities / f"{ids[kind]}.yml"
        path.write_text(yaml.safe_dump(ability, sort_keys=False,
                                       allow_unicode=True), encoding="utf-8")
        written += [payloads / payload, path]
    if "defense" not in ids:
        raise ValueError(f"No defense.sh in {source}; nothing to add")

    index_file = library_dir / "library.json"
    index = reports._read_json(index_file)
    index[tid] = {
        "technique": plan.get("technique", ""),
        "tactic": result.tactic,
        "score": result.score,
        "added": datetime.now().astimezone().isoformat(timespec="seconds"),
        "abilities": ids,
        "tested_with": result.reports,
        "parameters": params,
    }
    index_file.write_text(json.dumps(index, indent=2, ensure_ascii=False),
                          encoding="utf-8")
    return written + [index_file]
