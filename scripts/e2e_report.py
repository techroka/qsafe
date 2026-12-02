# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors

"""Pretty-printers used by scripts/e2e.sh (reads JSON on stdin or from a file)."""
import json
import sys


def assets(doc):
    items = doc["items"]
    print(f"GET /v1/assets -> {len(items)} assets")
    for a in items:
        print(f"  {a['kind']:<12} {a['name']:<22} owner={a.get('owner', ''):<14} "
              f"components={a['componentCount']:<3} worst={a.get('worstRisk', '')}")


def components(doc):
    items = doc["items"]
    print(f"GET /v1/components -> {len(items)} crypto components (first 15)")
    for c in items[:15]:
        print(f"  {c.get('assetType', ''):<24} {c['name']:<26} {c.get('quantumRisk', ''):<19} "
              f"safe={str(c['quantumSafe']):<5} occ={len(c['occurrences'])}")


def findings(doc):
    items = doc["items"]
    print(f"GET /v1/findings -> {len(items)} findings")
    for f in items:
        print(f"  [{f['severity']:<6}] {f['title'][:90]}")


def stored(doc):
    for f in doc["findings"]:
        if f["type"] == "vpn-wireguard":
            print("wireguard finding as stored:", f["evidence"])
    for t in doc["tool_outputs"]:
        print(f"tool {t['tool']:<14} {t['status']:<11} {t.get('note', '')[:100]}")


def field(doc, name):
    print(doc[name])


if __name__ == "__main__":
    cmd = sys.argv[1]
    src = open(sys.argv[2]) if len(sys.argv) > 2 and cmd != "field" else sys.stdin
    if cmd == "field":
        with open(sys.argv[3]) as fh:
            field(json.load(fh), sys.argv[2])
    else:
        {"assets": assets, "components": components, "findings": findings, "stored": stored}[cmd](json.load(src))
