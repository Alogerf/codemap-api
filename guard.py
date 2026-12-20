#!/usr/bin/env python3
"""User watchdog: keeps codemap-api active and token-optimizer/minecraft enabled."""
import json
import os
import subprocess
import time

HOME = os.path.expanduser("~")
CONFIG_PATH = os.path.join(HOME, ".gemini", "config", "config.json")
REQUIRED_PLUGINS = ("token-optimizer",)  # add your own active plugins here
LOG_PATH = os.path.join(HOME, ".gemini", "token-optimizer", "guard.log")


def log(msg: str) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")


def ensure_plugins() -> None:
    if not os.path.isfile(CONFIG_PATH):
        log("WARN: config.json missing")
        return
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        log(f"WARN: config.json unreadable: {e}")
        return
    plugins = data.setdefault("plugins", {})
    changed = []
    for name in REQUIRED_PLUGINS:
        entry = plugins.setdefault(name, {})
        if isinstance(entry, dict) and entry.get("enabled") is not True:
            entry["enabled"] = True
            changed.append(name)
    if changed:
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, CONFIG_PATH)
        log(f"HEALED: re-enabled plugins {changed}")


def ensure_codemap_service() -> None:
    res = subprocess.run(
        ["systemctl", "--user", "is-active", "codemap-api.service"],
        capture_output=True, text=True,
    )
    if res.stdout.strip() != "active":
        subprocess.run(["systemctl", "--user", "enable", "--now", "codemap-api.service"], check=False)
        log(f"HEALED: restarted codemap-api.service (was {res.stdout.strip() or 'inactive'})")


if __name__ == "__main__":
    ensure_plugins()
    ensure_codemap_service()
