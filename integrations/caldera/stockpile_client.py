"""Finds attack implementations (abilities) in MITRE Caldera Stockpile."""
import io
import json
import tarfile
from pathlib import Path

import requests
import yaml
from pydantic import BaseModel

# A fixed commit, so results are repeatable. Use the commit of
# the Stockpile plugin that your Caldera server runs
STOCKPILE_COMMIT = "996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc"
STOCKPILE_URL = (
    f"https://codeload.github.com/mitre/stockpile/tar.gz/{STOCKPILE_COMMIT}"
)
STOCKPILE_FILE = Path(__file__).parent / f"stockpile-{STOCKPILE_COMMIT[:7]}.json"


class StockpileAbility(BaseModel):
    """One Caldera ability for one platform."""
    id: str
    name: str
    description: str
    tactic: str
    technique_id: str
    technique_name: str
    platform: str
    executor: str
    command: str
    cleanup: str
    # Files the ability downloads from the Caldera server
    payloads: list[str]
    # Needs facts, written as #{name}, that an earlier ability
    # or a fact source must supply
    needs_facts: bool
    privilege: str


def _as_text(value) -> str:
    if isinstance(value, list):
        return "\n".join(str(item) for item in value)
    return str(value or "").strip()


def _read_ability(raw: dict) -> list[dict]:
    """One entry per platform and executor. Stockpile has two formats."""
    technique = raw.get("technique") or {}
    common = {
        "id": str(raw.get("id", "")),
        "name": str(raw.get("name", "")).strip(),
        "description": _as_text(raw.get("description")),
        "tactic": str(raw.get("tactic", "")).strip(),
        "technique_id": str(
            technique.get("attack_id") or raw.get("technique_id") or ""
        ).strip(),
        "technique_name": str(
            technique.get("name") or raw.get("technique_name") or ""
        ).strip(),
        "privilege": str(raw.get("privilege") or ""),
    }
    executors = []
    # Format 1: platforms -> platform names -> executor names -> details
    for platforms, by_executor in (raw.get("platforms") or {}).items():
        for executors_names, details in (by_executor or {}).items():
            for platform in platforms.split(","):
                for executor in executors_names.split(","):
                    executors.append((platform, executor, details or {}))
    # Format 2: a list of executors, each with its platform
    for details in raw.get("executors") or []:
        executors.append((details.get("platform", ""),
                          details.get("name", ""), details))

    abilities = []
    for platform, executor, details in executors:
        command = _as_text(details.get("command"))
        abilities.append({
            **common,
            "platform": platform.strip(),
            "executor": executor.strip(),
            "command": command,
            "cleanup": _as_text(details.get("cleanup")),
            "payloads": [str(p) for p in details.get("payloads") or []],
            "needs_facts": "#{" in command,
        })
    return abilities


def _download_stockpile() -> None:
    """Download Stockpile once and keep only the abilities, as JSON."""
    response = requests.get(STOCKPILE_URL, timeout=60)
    response.raise_for_status()
    abilities = []
    with tarfile.open(fileobj=io.BytesIO(response.content)) as archive:
        for member in archive.getmembers():
            if (
                member.isfile()
                and "/data/abilities/" in member.name
                and member.name.endswith(".yml")
            ):
                content = archive.extractfile(member).read()
                for raw in yaml.safe_load(content) or []:
                    abilities.extend(_read_ability(raw))
    STOCKPILE_FILE.write_text(
        json.dumps(abilities, indent=1), encoding="utf-8"
    )


def get_abilities(
    attack_id: str, platform: str | None = None
) -> list[StockpileAbility]:
    """Abilities for an ATT&CK technique and its sub-techniques.

    For T1003 this returns T1003 and T1003.008, but for T1003.008
    it returns only T1003.008, because T1003 may be another method.
    """
    if not STOCKPILE_FILE.exists():
        _download_stockpile()

    wanted = attack_id.strip().upper()
    found = []
    for raw in json.loads(STOCKPILE_FILE.read_text(encoding="utf-8")):
        ability = StockpileAbility(**raw)
        technique = ability.technique_id.upper()
        if technique != wanted and not technique.startswith(wanted + "."):
            continue
        if platform and ability.platform != platform:
            continue
        found.append(ability)
    return found


# Runs only when you execute this module directly
if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("ATT&CK technique ID (for example T1003): ")
    chosen_platform = sys.argv[2] if len(sys.argv) > 2 else None
    for ability in get_abilities(chosen_id, chosen_platform):
        print(f"{ability.id}  {ability.platform}/{ability.executor}  "
              f"{ability.technique_id}  {ability.name}")
