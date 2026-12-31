"""Runs an agent and logs the call: input, output, times and tokens.

The conversation is saved in the standard chat format: a list of messages,
each with a "role" (system / user / assistant / tool) and its "content".

See the statistics of all the runs with:  python -m common.run_log
"""
import csv
import json
import time
from datetime import datetime
from pathlib import Path

from langchain_core.messages import convert_to_openai_messages

# Logs are saved in <project>/experiments/runs/<technique ID>/
RUNS_DIR = Path(__file__).resolve().parents[1] / "experiments" / "runs"


# 1. Run an agent, and log the call even if it fails
def run_logged(agent, agent_name, technique_id, system_prompt, content):
    """Send one message to the agent and return its structured answer."""
    start = datetime.now().astimezone()
    timer = time.perf_counter()
    record = {
        "agent": agent_name,
        "technique_id": technique_id,
        "status": "error",
        "error": None,
        "start_time": start.isoformat(timespec="seconds"),
        "duration_seconds": None,
        "model": None,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "system_prompt": system_prompt,
        "input": content,
        "output": None,
        "messages": [],
    }
    try:
        result = agent.invoke(
            {"messages": [{"role": "user", "content": content}]}
        )
        answer = result["structured_response"]
        record["status"] = "success"
        record["output"] = answer.model_dump()
        record["messages"] = [
            {"role": "system", "content": system_prompt},
            *convert_to_openai_messages(result["messages"]),
        ]
        add_usage(record, result["messages"])
        return answer
    except Exception as error:
        record["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        record["duration_seconds"] = round(time.perf_counter() - timer, 2)
        save_record(record, start)


# 2. Add the model name and the token counts that the model reported
def add_usage(record, messages):
    for message in messages:
        usage = getattr(message, "usage_metadata", None) or {}
        for key in ("input_tokens", "output_tokens", "total_tokens"):
            record[key] += usage.get(key, 0)
        details = getattr(message, "response_metadata", None) or {}
        record["model"] = details.get("model_name") or record["model"]


# 3. Save one call as a new file. Old files are never overwritten
def save_record(record, start):
    folder = RUNS_DIR / record["technique_id"]
    folder.mkdir(parents=True, exist_ok=True)
    name = f"{start:%Y%m%d-%H%M%S-%f}-{record['agent']}.json"
    (folder / name).write_text(
        json.dumps(record, indent=2, ensure_ascii=False, default=str),
        encoding="utf-8",
    )


# 4. Statistics of all the runs, also saved as a table for Excel
COLUMNS = [
    "start_time", "agent", "technique_id", "status", "duration_seconds",
    "input_tokens", "output_tokens", "total_tokens", "model", "error",
]


def print_statistics():
    records = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in RUNS_DIR.glob("*/*.json")
    ]
    records.sort(key=lambda record: record["start_time"])
    if not records:
        print("No runs yet")
        return

    print(f"{'agent':<14}{'runs':>6}{'failed':>8}"
          f"{'avg sec':>9}{'max sec':>9}{'avg tokens':>12}{'tokens':>9}")
    for agent in sorted({record["agent"] for record in records}):
        runs = [r for r in records if r["agent"] == agent]
        good = [r for r in runs if r["status"] == "success"]
        # Times and averages count only the successful runs
        seconds = [r["duration_seconds"] for r in good] or [0]
        tokens = [r["total_tokens"] for r in good] or [0]
        print(f"{agent:<14}{len(runs):>6}{len(runs) - len(good):>8}"
              f"{sum(seconds) / len(seconds):>9.1f}{max(seconds):>9.1f}"
              f"{sum(tokens) / len(tokens):>12.0f}{sum(tokens):>9}")

    table = RUNS_DIR / "summary.csv"
    try:
        with open(table, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, COLUMNS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(records)
        print(f"Saved to: {table}")
    except PermissionError:
        print("summary.csv is open in another program. Close it and retry.")


# 5. Runs only when you execute this module directly
if __name__ == "__main__":
    print_statistics()