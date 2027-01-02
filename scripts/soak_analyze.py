#!/usr/bin/env python3
"""Analysis shared by scripts/soak.sh and scripts/soak_inproc.sh: soak_analyze.py <out dir> <load exit code> [server.out name].
Reads the STAT lines (one per 10 s; the first ones are the idle baseline), prints a summary and RESULT: PASS/FAIL (exit code 0/1)."""
import sys,re,statistics as st,glob
out,crc=sys.argv[1],int(sys.argv[2])
logname=sys.argv[3] if len(sys.argv)>3 else "server.out"
rows=[]
for l in open(out+"/"+logname):
    if l.startswith("STAT"):
        rows.append({k:int(v) for k,v in (x.split("=") for x in l.split()[1:])})
if len(rows)<8: print("FAIL too few STAT lines",len(rows)); sys.exit(1)
idle=rows[0]; last=rows[-1]
load=[r for r in rows if r["accepted"]>idle["accepted"]+0 and r["active"]>=0][:-2] or rows[1:-2]
# load period = from first line with growth until the line before the drain
first=next(i for i,r in enumerate(rows) if r["accepted"]>idle["accepted"])
lastload=max(i for i,r in enumerate(rows) if r["accepted"]<last["accepted"])
seg=rows[first:lastload+1]
n=len(seg); q=n//4
q2=[r["rss_kb"] for r in seg[q:2*q]]; q4=[r["rss_kb"] for r in seg[3*q:]]
m2,m4=st.median(q2),st.median(q4)
print(f"server: {last['accepted']} connections accepted, {last['finished']} finished cleanly, {last['failed']} failed or abandoned (includes the deliberately bad ones), tls12={last['tls12']} resumed={last['resumed']} compressed={last['compressed']} with client certificate={last['clientcert']} early-data accepted={last.get('early',0)}")
print(f"RSS kB: idle {idle['rss_kb']}, max {max(r['rss_kb'] for r in rows)}, median 2nd quarter {m2}, median 4th quarter {m4}, final {last['rss_kb']}; peak threads {max(r['threads'] for r in rows)}, peak fds {max(r['fds'] for r in rows)}, peak active {max(r['active'] for r in rows)}")
print(f"after the drain: active={last['active']} fds={last['fds']} (idle {idle['fds']}) threads={last['threads']} (idle {idle['threads']})")
bad=[]
if crc!=0: bad.append("the FerroTLS client driver reported unexpected failures")
for f in glob.glob(out+"/*.result"):
    if not open(f).read().strip().endswith("unexpected_failures=0"): bad.append(f.split("/")[-1]+" has unexpected failures (see peer_errors.txt)")
if last["active"]!=0: bad.append("connections still active after the drain")
if last["fds"]>idle["fds"]: bad.append("descriptors above the idle level")
if last["threads"]>idle["threads"]: bad.append("threads above the idle level")
if m4>m2*1.10+2048: bad.append("RSS grew more than 10 percent + 2 MB between the 2nd and 4th quarter")
print("RESULT:", "PASS" if not bad else "FAIL: "+"; ".join(bad))
sys.exit(1 if bad else 0)
