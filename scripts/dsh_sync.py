#!/usr/bin/env python3
"""Sync ARTEX findings into DSH redteam payloads.

Reads findings from a running ARTEX instance (JSON export for metadata, the
md-zip export for the bound raw request/response), and writes a JSON file whose
entries match the `redteam_vuln_add` tool fields so the DSH lead can record
them without re-typing.

Usage:
    python3 scripts/dsh_sync.py --base http://127.0.0.1:8787 \
        --user admin --password '...' --out ./dsh_sync_out

    # or with env
    ARTEX_USER=admin ARTEX_PASS='...' python3 scripts/dsh_sync.py

Output:
    <out>/dsh_vuln_payloads.json   list of redteam_vuln_add payloads
    <out>/src_report.md            中文 SRC 报告 (src-md export)
    <out>/summary.json             花名册：id / title / severity / 是否有流量证据

No third-party dependencies (standard library only).
"""
import argparse
import io
import json
import os
import sys
import urllib.parse
import urllib.request
import zipfile


def _req(base, method, path, token=None, body=None, raw=False, timeout=120):
    url = base.rstrip("/") + path
    data = None
    headers = {"Accept": "*/*"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        payload = r.read()
        if raw:
            return payload
        return json.loads(payload) if payload else None


def login(base, user, password):
    out = _req(base, "POST", "/api/auth/login", body={"username": user, "password": password})
    tok = (out or {}).get("token", "")
    if not tok:
        raise SystemExit("login failed: no token in response")
    return tok


def fetch_findings(base, token):
    return _req(base, "GET", "/api/exploration/findings/export?scope=all&format=json", token=token)


def fetch_zip(base, token):
    data = _req(base, "GET", "/api/exploration/findings/export?scope=all&format=md-zip", token=token, raw=True)
    return zipfile.ZipFile(io.BytesIO(data))


def fetch_src_md(base, token):
    data = _req(base, "GET", "/api/exploration/findings/export?scope=all&format=src-md", token=token, raw=True)
    return data.decode("utf-8", "replace")


def _zip_text(zf, name):
    try:
        return zf.read(name).decode("utf-8", "replace")
    except KeyError:
        return ""


def _first_url(f):
    for b in f.get("traffic_bindings") or []:
        u = ((b.get("snapshot") or {}).get("url") or "").strip()
        if u:
            return u
    for a in f.get("assets") or []:
        label = (a.get("label") or "").strip()
        if label.startswith("http"):
            return label
    return ""


def _first_method(f):
    for b in f.get("traffic_bindings") or []:
        m = ((b.get("snapshot") or {}).get("method") or "").strip()
        if m:
            return m
    return "GET"


def build_payloads(findings, zf):
    payloads = []
    for f in findings:
        fid = str(f.get("finding_id") or f.get("id") or "").strip()
        title = (f.get("name") or "").strip() or (f.get("vulnclass") or "").strip() or "(untitled)"
        sev = (f.get("severity") or "info").strip().lower()
        vstat = (f.get("verification_status") or "").strip()
        status = "confirmed" if vstat == "verified" else "candidate"
        summary = (f.get("summary") or "").strip()
        evidence = (f.get("evidence") or "").strip()
        report = (f.get("report") or "").strip()

        # raw request / response: first binding of the first finding that has it
        req_text = resp_text = ""
        for b in f.get("traffic_bindings") or []:
            bid = str(b.get("id") or "").strip()
            if not fid or not bid:
                continue
            rq = _zip_text(zf, f"evidence/{fid}/{bid}/request.http")
            rs = _zip_text(zf, f"evidence/{fid}/{bid}/response.http")
            if rq:
                req_text = rq
                resp_text = rs
                break

        parts = []
        if summary:
            parts.append("摘要：" + summary)
        if evidence:
            parts.append("证据：\n" + evidence[:4000])
        if report:
            parts.append("复现步骤：\n" + report[:4000])
        if f.get("confidence_rationale"):
            parts.append("结论依据：" + str(f.get("confidence_rationale"))[:1000])
        ev = f"ARTEX finding id={fid} | status={f.get('status')} | verification={vstat or 'n/a'}\n" + "\n\n".join(parts)

        payloads.append({
            "title": title,
            "severity": sev,
            "status": status,
            "evidence": ev[:8000],
            "target": _first_url(f),
            "request": req_text,
            "response": resp_text,
            "method": _first_method(f),
            "found_by_agent": "artex",
            "artex_id": fid,
            "vulnclass": f.get("vulnclass") or "",
            "report_state": f.get("report_state") or "",
        })
    return payloads


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.environ.get("ARTEX_BASE", "http://127.0.0.1:8787"))
    ap.add_argument("--user", default=os.environ.get("ARTEX_USER", ""))
    ap.add_argument("--password", default=os.environ.get("ARTEX_PASS", ""))
    ap.add_argument("--out", default="./dsh_sync_out")
    args = ap.parse_args()

    if not args.user or not args.password:
        raise SystemExit("missing --user/--password (or ARTEX_USER/ARTEX_PASS)")

    token = login(args.base, args.user, args.password)
    findings = fetch_findings(args.base, token)
    if not isinstance(findings, list):
        raise SystemExit("unexpected findings export shape: %r" % type(findings))
    zf = fetch_zip(args.base, token)
    payloads = build_payloads(findings, zf)

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "dsh_vuln_payloads.json"), "w") as fh:
        json.dump({"vulns": payloads}, fh, ensure_ascii=False, indent=2)

    summary = [
        {"artex_id": p["artex_id"], "title": p["title"], "severity": p["severity"],
         "has_request": bool(p["request"]), "has_response": bool(p["response"]),
         "target": p["target"], "status": p["status"]}
        for p in payloads
    ]
    with open(os.path.join(args.out, "summary.json"), "w") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    try:
        md = fetch_src_md(args.base, token)
        with open(os.path.join(args.out, "src_report.md"), "w") as fh:
            fh.write(md)
    except Exception as e:  # noqa: BLE001 - a missing report export should not lose payloads
        print("warn: src-md export failed:", e, file=sys.stderr)

    print(f"findings: {len(payloads)} -> {os.path.join(args.out, 'dsh_vuln_payloads.json')}")
    for p in payloads:
        print(f"  [{p['severity']:<8}] {p['artex_id']:<4} {p['title'][:60]} req={'Y' if p['request'] else 'n'} url={p['target'][:80]}")


if __name__ == "__main__":
    main()
