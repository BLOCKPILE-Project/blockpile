"""Talks to the Caldera server through its REST API (v2).

Settings, in .env (see .env.example):
  CALDERA_URL=http://localhost:8888
  CALDERA_API_KEY=<api_key_red from the Caldera conf>

Caldera in a VirtualBox machine: forward port 8888 of the NAT adapter
to the host, then http://localhost:8888 works from Windows too.
"""
import os
from datetime import datetime
from typing import Optional

import requests
from dotenv import load_dotenv

load_dotenv()

CALDERA_URL = os.getenv("CALDERA_URL", "http://localhost:8888").rstrip("/")
CALDERA_API_KEY = os.getenv("CALDERA_API_KEY", "")


class CalderaError(ValueError):
    """Caldera could not be used: not reachable, refused, or failed."""


def _call(method: str, path: str, body: dict | None = None):
    if not CALDERA_API_KEY:
        raise CalderaError("CALDERA_API_KEY is not set. Put api_key_red "
                           "from the Caldera conf in .env.")
    try:
        response = requests.request(
            method, f"{CALDERA_URL}/api/v2/{path}",
            headers={"KEY": CALDERA_API_KEY}, json=body, timeout=30,
        )
    except requests.ConnectionError as error:
        raise CalderaError(
            f"Caldera is not reachable at {CALDERA_URL}. Is the server "
            "running, and is port 8888 forwarded from the VM?") from error
    except requests.RequestException as error:   # timeout and the rest
        raise CalderaError(f"Caldera did not answer: {error}") from error
    if response.status_code in (401, 403):
        raise CalderaError("Caldera refused the API key. Set "
                           "CALDERA_API_KEY in .env to api_key_red from "
                           "the Caldera conf.")
    if not response.ok:
        raise CalderaError(f"Caldera answered {response.status_code} to "
                           f"{method} {path}: {response.text[:200]}")
    return response.json()


def list_operations() -> list[dict]:
    return _call("GET", "operations")


def operations_since(since: Optional[datetime]) -> list[dict]:
    """Operations that started at or after this time (all if None).
    Uses the start time in the list, so old reports are never fetched."""
    from agents.analyzer.reports import parse_time
    out = []
    for op in list_operations():
        start = parse_time(op.get("start"))
        if since is None or (start is not None and start >= since):
            out.append(op)
    return out


def find_operation(ref: str) -> dict:
    """An operation by its id, its exact name, or a unique part of it."""
    operations = list_operations()
    for operation in operations:
        if ref in (operation["id"], operation["name"]):
            return operation
    matches = [o for o in operations if ref.lower() in o["name"].lower()]
    if len(matches) == 1:
        return matches[0]
    names = ", ".join(f"'{o['name']}'" for o in matches or operations)
    problem = "matches several" if matches else "matches none"
    raise CalderaError(f"'{ref}' {problem} of the operations: {names}")


def fetch_report(operation_id: str) -> dict:
    """The same Full Report as Download in the UI, with agent output."""
    return _call("POST", f"operations/{operation_id}/report",
                 {"enable_agent_output": True})
