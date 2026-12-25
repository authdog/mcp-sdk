#!/usr/bin/env python3
"""Validate every vector file against schema.json, check id uniqueness, and check
that the parity matrix in README.md states the real vector counts.

Usage: pip install jsonschema && python conformance/validate.py
"""

import json
import sys
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent
validators = {
    "pure": Draft202012Validator(json.loads((ROOT / "pure.schema.json").read_text())),
}
default_validator = Draft202012Validator(json.loads((ROOT / "schema.json").read_text()))

failed = False
seen_ids = set()
counts = Counter()
for path in sorted(ROOT.glob("*/*.json")):
    doc = json.loads(path.read_text())
    validator = validators.get(path.parent.name, default_validator)
    for err in validator.iter_errors(doc):
        failed = True
        where = "/".join(str(p) for p in err.absolute_path)
        print(f"{path.name}: {where}: {err.message}")
    counts[path.parent.name] += len(doc.get("vectors", []))
    for vector in doc.get("vectors", []):
        key = (doc.get("suite"), vector.get("id"))
        if key in seen_ids:
            failed = True
            print(f"{path.name}: duplicate vector id {vector.get('id')}")
        seen_ids.add(key)
        # Vectors must never carry anything that looks like a real credential.
        token = vector.get("token", "")
        if "op" in vector:
            continue
        if token.strip() and "fake" not in token and token.count(".") != 2:
            failed = True
            print(f"{path.name}: {vector['id']}: token must be an obvious fake")

header = f"| SDK | baseline ({counts['vectors']}) | jwt tier ({counts['jwt']}) | pure tier ({counts['pure']}) |"
if header not in (ROOT / "README.md").read_text():
    failed = True
    print(f"README.md: the parity matrix header must be: {header}")

print(f"{len(seen_ids)} vectors validated")
sys.exit(1 if failed else 0)
