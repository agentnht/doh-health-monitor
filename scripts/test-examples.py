#!/usr/bin/env python3
"""Keep the human-facing examples synchronized with the canonical defaults."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAIRS = (
    ("examples/config.example.json", "defaults/config.json"),
    ("examples/doh-servers.example.txt", "defaults/doh-servers.txt"),
    ("examples/tst-domen.example.txt", "defaults/tst-domen.txt"),
)

for example, canonical in PAIRS:
    example_path = ROOT / example
    canonical_path = ROOT / canonical
    if example_path.read_bytes() != canonical_path.read_bytes():
        raise SystemExit(
            f"[FAIL] {example} is out of sync with canonical source {canonical}"
        )

config = json.loads((ROOT / "examples/config.example.json").read_text(encoding="utf-8"))
if not isinstance(config, dict):
    raise SystemExit("[FAIL] examples/config.example.json must contain a JSON object")
print("Repository examples are valid and synchronized with defaults.")
