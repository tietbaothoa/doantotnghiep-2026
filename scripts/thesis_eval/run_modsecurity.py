"""External baseline: ModSecurity v3 + full OWASP CRS (official image
owasp/modsecurity-crs:nginx), blocking mode, anomaly threshold 5.

Each test record is replayed as the request line found in its combined log
line (method + exact URI, POST bodies already folded into the query string)
plus its User-Agent. HTTP 403 = blocked = predicted attack. The backend is
unreachable on purpose: allowed requests return 502, so only the WAF decides.

Usage:
    python scripts/thesis_eval/run_modsecurity.py --paranoia 1 2
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.thesis_eval.run_benchmark import DATASETS, metrics, per_type_recall, read_jsonl  # noqa: E402

OUT = ROOT / "scripts/generated/thesis_eval"
IMAGE = "owasp/modsecurity-crs:nginx"
NAME = "thesis-modsec"
PORT = 18080
_REQ = re.compile(r'"([A-Z]+) (.+?) HTTP/[0-9.]+"')


def _wire_uri(uri: str) -> str:
    """Percent-encode bytes that cannot appear raw in an HTTP request line
    (spaces, control chars, non-ASCII), as a real client would send them.
    Logged URIs such as '?day=-1 UNION SELECT 1 --' contain raw spaces."""
    out = []
    for ch in uri:
        if ch <= " " or ch == "\x7f" or ord(ch) > 126:
            out.append("".join(f"%{b:02X}" for b in ch.encode("utf-8")))
        else:
            out.append(ch)
    return "".join(out)


def start(paranoia: int) -> None:
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    subprocess.run([
        "docker", "run", "-d", "--name", NAME, "-p", f"{PORT}:8080",
        "-e", "BACKEND=http://127.0.0.1:9", "-e", f"BLOCKING_PARANOIA={paranoia}",
        "-e", f"PARANOIA={paranoia}", "-e", "ANOMALY_INBOUND=5",
        # measure request (inbound) detection only: never block in the response phase,
        # whose error page from the unreachable backend would otherwise trip outbound rules
        "-e", "ANOMALY_OUTBOUND=10000",
        "-e", "MODSEC_AUDIT_ENGINE=Off", IMAGE,
    ], check=True, capture_output=True)
    for _ in range(60):
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=3)
            c.request("GET", "/?q=%27%20or%201%3D1--")
            st = c.getresponse().status
            c.close()
            if st in (403, 502):
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("ModSecurity container did not become ready")


def send(rec: dict) -> int:
    for attempt in range(6):
        st = _send_once(rec)
        if st != -1:
            return st
        time.sleep(1 + attempt)
    return -1


def _send_once(rec: dict) -> int:
    m = _REQ.search(rec.get("raw") or "")
    method, uri = (m.group(1), m.group(2)) if m else (rec.get("method", "GET"), rec.get("path", "/"))
    uri = _wire_uri(uri)
    try:
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)
        c.putrequest(method, uri, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", "localhost")
        c.putheader("User-Agent", (rec.get("user_agent") or "-")[:500])
        c.putheader("Accept", "*/*")
        c.endheaders()
        st = c.getresponse().status
        c.close()
        return st
    except Exception:
        return -1


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--paranoia", type=int, nargs="+", default=[1, 2])
    ap.add_argument("--workers", type=int, default=16)
    args = ap.parse_args()
    report = {}
    try:
        for pl in args.paranoia:
            start(pl)
            for ds in DATASETS:
                test = read_jsonl(DATASETS[ds] / "test.jsonl")
                y = np.array([int(r["label"]) for r in test])
                t0 = time.perf_counter()
                with ThreadPoolExecutor(args.workers) as ex:
                    status = list(ex.map(send, test))
                dt = time.perf_counter() - t0
                pred = np.array([1 if s == 403 else 0 for s in status])
                codes = {str(k): status.count(k) for k in sorted(set(status))}
                res = metrics(y, pred) | {
                    "status_codes": codes,
                    "requests_per_s": round(len(test) / dt, 1),
                    "per_type_recall": per_type_recall(test, pred),
                }
                report[f"modsec_crs_pl{pl}|{ds}"] = res
                print(f"PL{pl} {ds}: P={res['precision']:.4f} R={res['recall']:.4f} F1={res['f1']:.4f} "
                      f"FPR={res['fpr']:.4f} codes={codes}", flush=True)
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "modsecurity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
