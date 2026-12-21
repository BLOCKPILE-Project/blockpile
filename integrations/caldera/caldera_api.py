"""Talks to the Caldera server through its REST API (v2).

Settings, in .env:
  CALDERA_URL=http://localhost:8888
  CALDERA_API_KEY=ADMIN123     (api_key_red; ADMIN123 with --insecure)

Caldera in a VirtualBox machine: forward port 8888 of the NAT adapter
to the host, then http://localhost:8888 works from Windows too.
"""
import os

import requests
from dotenv import load_dotenv

load_dotenv()

CALDERA_URL = os.getenv("CALDERA_URL", "http://localhost:8888").rstrip("/")
CALDERA_API_KEY = os.getenv("CALDERA_API_KEY", "ADMIN123")


def _call(method: str, path: str, body: dict | None = None):
    try:
        response = requests.request(
            method, f"{CALDERA_URL}/api/v2/{path}",
            headers={"KEY": CALDERA_API_KEY}, json=body, timeout=30,
        )
    except requests.ConnectionError as error:
        raise ValueError(
            f"Caldera is not reachable at {CALDERA_URL}. Is the server "
            "running, and is port 8888 forwarded from the VM?") from error
    if response.status_code in (401, 403):
        raise ValueError("Caldera refused the API key. Set CALDERA_API_KEY "
                         "in .env to api_key_red from the Caldera conf.")
    response.raise_for_status()
    return response.json()


def list_operations() -> list[dict]:
    return _call("GET", "operations")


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
    raise ValueError(f"'{ref}' {problem} of the operations: {names}")


def fetch_report(operation_id: str) -> dict:
    """The same Full Report as Download in the UI, with agent output."""
    return _call("POST", f"operations/{operation_id}/report",
                 {"enable_agent_output": True})
