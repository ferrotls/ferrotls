#!/usr/bin/env python3
"""Runs NIST ACVP ML-KEM-768 vectors (usnistgov/ACVP-Server, gen-val/json-files/ML-KEM-*-FIPS203) through
examples/mlkem_oracle. Dev-only. Usage: python3 -I scripts/mlkem_acvp.py <path to ACVP-Server/gen-val/json-files>"""
import json, os, subprocess, sys
root = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
subprocess.run(["cargo", "build", "--release", "--example", "mlkem_oracle"], cwd=os.path.join(here, ".."), check=True)
p = subprocess.Popen([os.path.join(here, "..", "target", "release", "examples", "mlkem_oracle")],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(line):
    p.stdin.write(line + "\n"); p.stdin.flush()
    return p.stdout.readline().split()
def load(d):
    return (json.load(open(f"{root}/{d}/prompt.json")), json.load(open(f"{root}/{d}/expectedResults.json")))
n = bad = 0
def check(ok, what):
    global n, bad
    n += 1
    if not ok:
        bad += 1; print("MISMATCH", what)

prompt, exp = load("ML-KEM-keyGen-FIPS203")
for g, eg in zip(prompt["testGroups"], exp["testGroups"]):
    if g["parameterSet"] != "ML-KEM-768": continue
    want = {t["tcId"]: t for t in eg["tests"]}
    for t in g["tests"]:
        ek, dk = ask(f"keygen_dk {t['d']}{t['z']}")
        check(ek.upper() == want[t["tcId"]]["ek"].upper() and dk.upper() == want[t["tcId"]]["dk"].upper(), f"keyGen {t['tcId']}")
kg = n
prompt, exp = load("ML-KEM-encapDecap-FIPS203")
for g, eg in zip(prompt["testGroups"], exp["testGroups"]):
    if g["parameterSet"] != "ML-KEM-768": continue
    want = {t["tcId"]: t for t in eg["tests"]}
    for t in g["tests"]:
        w = want[t["tcId"]]
        if g["function"] == "encapsulation":
            c, k = ask(f"encaps {t['ek']} {t['m']}")
            check(c.upper() == w["c"].upper() and k.upper() == w["k"].upper(), f"encaps {t['tcId']}")
        elif g["function"] == "decapsulation":
            r = ask(f"decaps_dk {t['dk']} {t['c']}")
            check(r and r[0].upper() == w["k"].upper(), f"decaps {t['tcId']}")
        elif g["function"] == "encapsulationKeyCheck":
            check(ask(f"ek_check {t['ek']}")[0] == str(w["testPassed"]).lower(), f"ek check {t['tcId']}")
        elif g["function"] == "decapsulationKeyCheck":
            check(ask(f"dk_check {t['dk']}")[0] == str(w["testPassed"]).lower(), f"dk check {t['tcId']}")
print(f"ACVP ML-KEM-768: {n} vectors ({kg} keyGen), {bad} mismatches")
sys.exit(1 if bad else 0)
