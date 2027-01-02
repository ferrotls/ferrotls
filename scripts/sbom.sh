#!/usr/bin/env bash
# Writes a CycloneDX 1.5 SBOM (JSON) for this crate to the file given (default: sbom.cdx.json). Offline; reads Cargo.toml and Cargo.lock.
# It lists the crate itself and every package in Cargo.lock (FerroCrypto: none; FerroTLS: ferrocrypto). It does NOT list the compiler,
# the standard library, build tools, or code vendored outside Cargo (there is none). Run from a clean tree before a release.
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-sbom.cdx.json}
python3 -I - "$OUT" <<'PY'
import json, re, sys, subprocess, datetime
toml = open("Cargo.toml").read()
def f(k):
    m = re.search(r'^%s\s*=\s*"([^"]*)"' % k, toml, re.M); return m.group(1) if m else ""
name, ver, lic = f("name"), f("version"), f("license")
comps = []
lock = open("Cargo.lock").read() if __import__("os").path.exists("Cargo.lock") else ""
for m in re.finditer(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"(?:\nsource = "([^"]+)")?', lock):
    n, v, src = m.groups()
    if n == name: continue
    c = {"type": "library", "name": n, "version": v, "purl": "pkg:cargo/%s@%s" % (n, v), "scope": "required"}
    c["properties"] = [{"name": "source", "value": src or "path or patch (see vendor/VENDOR.md if present)"}]
    comps.append(c)
doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
       "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "component": {"type": "library", "name": name, "version": ver, "purl": "pkg:cargo/%s@%s" % (name, ver),
                                  "licenses": [{"expression": lic}] if lic else []}},
       "components": comps}
json.dump(doc, open(sys.argv[1], "w"), indent=2); print("wrote", sys.argv[1], "-", len(comps), "dependency component(s)")
PY
