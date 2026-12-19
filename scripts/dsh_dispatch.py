#!/usr/bin/env python3
"""Dispatch a task to ARTEX from DSH.

Logs in to an ARTEX panel, optionally lists LLM profiles, then creates a task
with a precise scope (task-level allow rules), the chosen model profile and the
budget/shape flags.

Usage:
    # see available LLM profiles
    python3 scripts/dsh_dispatch.py --list-profiles

    # dispatch a task scoped to a domain + CIDR, on profile 3, with allow-list
    python3 scripts/dsh_dispatch.py --name "xzit-外部面" \
        --goal "找出可复现的高危漏洞（未授权/越权/注入/上传/SSRF/RCE）" \
        --description "徐州工程学院 授权演练；只测 allow 范围" \
        --allow-domain xzit.edu.cn --allow-cidr 211.87.126.0/24 \
        --profile-id 3 --timeout 7200

    # dry run: print the payload, do not create
    python3 scripts/dsh_dispatch.py ... --dry-run

Auth: --user/--password or env ARTEX_USER / ARTEX_PASS.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


def call(base, method, path, body=None, token=None, timeout=120):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def login(base, user, password):
    st, out = call(base, "POST", "/api/auth/login", {"username": user, "password": password})
    if st != 200 or not isinstance(out, dict) or not out.get("token"):
        raise SystemExit(f"login failed: {st} {str(out)[:300]}")
    return out["token"]


def list_profiles(base, token):
    st, out = call(base, "GET", "/api/llm/profiles", token=token)
    if st != 200:
        raise SystemExit(f"cannot list profiles: {st} {str(out)[:200]}")
    ps = out.get("profiles", []) if isinstance(out, dict) else []
    for p in ps:
        print(f"{p.get('id'):>3}  {p.get('name', ''):<32} {p.get('model', ''):<40} default={p.get('is_default')}")
    return ps


def build_payload(args):
    goal = args.goal.strip() or "找出可复现的高危漏洞（未授权/越权/注入/文件上传/SSRF/RCE），只报有证据能复现的。"
    desc = args.description.strip() or goal
    rules = []
    for d in args.allow_domain or []:
        rules.append({"enabled": True, "action": "allow", "kind": "domain_suffix",
                      "pattern": d.strip(), "note": "DSH dispatch: authorized target"})
    for c in args.allow_cidr or []:
        rules.append({"enabled": True, "action": "allow", "kind": "cidr",
                      "pattern": c.strip(), "note": "DSH dispatch: authorized target"})
    for ip in args.allow_ip or []:
        rules.append({"enabled": True, "action": "allow", "kind": "exact_ip",
                      "pattern": ip.strip(), "note": "DSH dispatch: authorized target"})
    payload = {
        "name": args.name.strip(),
        "description": desc,
        "goal": goal,
        "timeout_seconds": args.timeout,
        "target_gate": not args.no_target_gate,
        "turbo": not args.no_turbo,
        "coverage_enabled": True,
        "task_mode": args.mode,
    }
    if args.profile_id:
        payload["llm_profile_id"] = args.profile_id
    if args.seed_first:
        payload["seed_first_intent"] = True
    if rules:
        payload["intercept_rules"] = rules
    return payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.environ.get("ARTEX_BASE", "http://127.0.0.1:8787"))
    ap.add_argument("--user", default=os.environ.get("ARTEX_USER", "ARTEX"))
    ap.add_argument("--password", default=os.environ.get("ARTEX_PASS", ""))
    ap.add_argument("--list-profiles", action="store_true")
    ap.add_argument("--name", default="")
    ap.add_argument("--description", default="")
    ap.add_argument("--goal", default="")
    ap.add_argument("--profile-id", type=int, default=0)
    ap.add_argument("--allow-domain", action="append", default=[])
    ap.add_argument("--allow-cidr", action="append", default=[])
    ap.add_argument("--allow-ip", action="append", default=[])
    ap.add_argument("--timeout", type=int, default=0)
    ap.add_argument("--mode", default="goal", choices=["goal", "coverage"])
    ap.add_argument("--no-target-gate", action="store_true")
    ap.add_argument("--no-turbo", action="store_true")
    ap.add_argument("--seed-first", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if args.dry_run:
        payload = build_payload(args)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    if not args.password:
        raise SystemExit("missing --password (or ARTEX_PASS)")
    token = login(args.base, args.user, args.password)
    if args.list_profiles:
        list_profiles(args.base, token)
        return

    payload = build_payload(args)
    if not payload["name"]:
        raise SystemExit("missing --name")
    st, out = call(args.base, "POST", "/api/tasks", payload, token=token, timeout=180)
    if st not in (200, 201):
        raise SystemExit(f"create task failed: {st} {str(out)[:500]}")
    tid = out.get("id") if isinstance(out, dict) else None
    print(f"task created: id={tid} name={out.get('name','')!r} status={out.get('status','') if isinstance(out,dict) else ''}")
    print(json.dumps(out, ensure_ascii=False)[:600])


if __name__ == "__main__":
    main()
