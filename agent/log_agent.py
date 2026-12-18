

import argparse
import json
import socket
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

STATE_SUFFIX = ".agent_state.json"


def load_config(config_path: str) -> dict:
    with open(config_path, "r") as f:
        config = json.load(f)

    config.setdefault("hostname", socket.gethostname())
    config.setdefault("source", "syslog")
    config.setdefault("poll_interval_seconds", 3)
    config.setdefault("batch_size", 50)
    config.setdefault("heartbeat_interval_seconds", 30)

    required = ["server_url", "api_key", "agent_name", "log_file"]
    missing = [k for k in required if k not in config]
    if missing:
        print(f"Config is missing required fields: {missing}")
        sys.exit(1)

    return config


def state_file_for(log_file: str) -> Path:
    return Path(str(log_file) + STATE_SUFFIX)


def load_offset(log_file: str) -> int:
    state_path = state_file_for(log_file)
    if state_path.exists():
        try:
            return json.loads(state_path.read_text()).get("offset", 0)
        except Exception:
            return 0
    return 0


def save_offset(log_file: str, offset: int) -> None:
    state_file_for(log_file).write_text(json.dumps({"offset": offset}))


def read_new_lines(log_file: str, offset: int) -> tuple:
    path = Path(log_file)
    if not path.exists():
        return [], offset

    size = path.stat().st_size
    if size < offset:
        # File was rotated/truncated - start over.
        offset = 0

    lines = []
    with open(path, "r", errors="replace") as f:
        f.seek(offset)
        for line in f:
            if line.strip():
                lines.append(line.rstrip("\n"))
        offset = f.tell()

    return lines, offset


def post_json(url: str, api_key: str, payload: dict, timeout: int = 10) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_batch(config: dict, lines: list) -> None:
    events = [{"raw": {"line": line, "collected_at": datetime.now(timezone.utc).isoformat()}} for line in lines]
    payload = {
        "agent_name": config["agent_name"],
        "source": config["source"],
        "hostname": config["hostname"],
        "events": events,
    }
    url = config["server_url"].rstrip("/") + "/api/v1/stream/ingest"
    result = post_json(url, config["api_key"], payload)
    print(
        f"[{datetime.now().isoformat(timespec='seconds')}] sent {len(lines)} lines -> "
        f"{result.get('incidents_created', '?')} incidents created, "
        f"rules fired: {result.get('rules_fired', [])}"
    )


def send_heartbeat(config: dict) -> None:
    url = config["server_url"].rstrip("/") + "/api/v1/stream/agents/heartbeat"
    payload = {"agent_name": config["agent_name"], "hostname": config["hostname"], "status": "online"}
    try:
        post_json(url, config["api_key"], payload)
    except Exception as e:
        print(f"Heartbeat failed: {e}")


def run(config: dict) -> None:
    log_file = config["log_file"]
    offset = load_offset(log_file)
    last_heartbeat = 0.0

    print(f"Agent '{config['agent_name']}' watching {log_file} -> {config['server_url']}")

    while True:
        try:
            lines, new_offset = read_new_lines(log_file, offset)
            all_sent = True

            for i in range(0, len(lines), config["batch_size"]):
                chunk = lines[i:i + config["batch_size"]]
                try:
                    send_batch(config, chunk)
                except urllib.error.HTTPError as e:
                    print(f"Server rejected batch ({e.code}): {e.read().decode(errors='replace')}")
                    all_sent = False
                    break
                except urllib.error.URLError as e:
                    print(f"Could not reach server, will retry next cycle: {e}")
                    all_sent = False
                    break

            if all_sent:
                offset = new_offset
                save_offset(log_file, offset)
            # else: keep old offset so unsent lines are retried next cycle
            # (already-sent chunks in this pass may be resent too - acceptable
            # for a v1 tool; add per-line acknowledgement if you need exactly-once)

            now = time.time()
            if now - last_heartbeat >= config["heartbeat_interval_seconds"]:
                send_heartbeat(config)
                last_heartbeat = now

        except KeyboardInterrupt:
            print("\nAgent stopped.")
            break
        except Exception as e:
            print(f"Agent loop error (continuing): {e}")

        time.sleep(config["poll_interval_seconds"])


def main():
    parser = argparse.ArgumentParser(description="SOC Insight AI log forwarding agent")
    parser.add_argument("--config", required=True, help="Path to agent JSON config file")
    args = parser.parse_args()

    config = load_config(args.config)
    run(config)


if __name__ == "__main__":
    main()