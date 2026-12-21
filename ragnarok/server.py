#!/usr/bin/env python3
"""
Ragnarok local web server.

Binds to 127.0.0.1 only and serves a UI for picking a playbook (single target,
batch target list / list.txt upload, or Run All), watching live SSE progress,
and downloading HTML reports, STIX 2.1 bundles, manifests, and forensic .zip archives.
"""

from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path
from typing import Dict, List

from flask import (Flask, Response, abort, redirect, render_template, request,
                   send_from_directory, url_for)

from .engine import RUNS_DIR, get_playbook, list_playbooks, run_playbook
from .steps import _is_transparent_active, _thorion_cmd

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["RAGNAROK_CONFIG"] = {}

# In-memory store for batch target lists submitted via POST /batch
_BATCH_STORE: Dict[str, List[str]] = {}


def _params_from_request() -> Dict[str, str]:
    reserved = {"pid", "batch_id"}
    return {k: v for k, v in request.args.items() if k not in reserved and v != ""}


def _recent_runs(limit: int = 20) -> List[Dict]:
    if not RUNS_DIR.exists():
        return []
    runs = []
    for d in sorted(RUNS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not d.is_dir():
            continue
        runs.append({
            "name": d.name,
            "has_report": bool(list(d.glob("report_*.html"))),
            "has_pdf": bool(list(d.glob("report_*.pdf"))),
            "has_bundle": (d / "evidence_bundle.zip").exists(),
            "has_manifest": (d / "manifest.json").exists(),
            "has_stix": (d / "stix2_bundle.json").exists(),
        })
        if len(runs) >= limit:
            break
    return runs


@app.route("/")
def index():
    return render_template(
        "index.html",
        playbooks=list_playbooks(),
        recent_runs=_recent_runs(),
        proxy_active=_is_transparent_active(),
    )


@app.route("/batch", methods=["POST"])
def batch_submit():
    """Accept a pasted list of .onion URLs and/or uploaded list.txt file."""
    pid = request.form.get("pid", "onion_recon")
    raw_lines: List[str] = []
    pasted = request.form.get("targets_text", "")
    if pasted:
        raw_lines.extend(pasted.splitlines())
    uploaded = request.files.get("targets_file")
    if uploaded and uploaded.filename:
        raw_lines.extend(uploaded.read().decode("utf-8", errors="replace").splitlines())

    targets = []
    seen = set()
    for line in raw_lines:
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        if t not in seen:
            seen.add(t)
            targets.append(t)

    if not targets:
        return redirect(url_for("index"))

    batch_id = uuid.uuid4().hex[:12]
    _BATCH_STORE[batch_id] = targets
    return redirect(url_for("run_page", pid=pid, batch_id=batch_id))


@app.route("/playbook/<pid>")
def playbook_form(pid: str):
    pb = get_playbook(pid)
    if pb is None:
        abort(404)
    return render_template(
        "playbook.html",
        pb=pb,
        prefill=_params_from_request(),
        proxy_active=_is_transparent_active(),
    )


@app.route("/run")
def run_page():
    pid = request.args.get("pid", "")
    batch_id = request.args.get("batch_id", "")
    params = _params_from_request()
    if pid != "all" and get_playbook(pid) is None:
        abort(404)
    name = "All .onion playbooks" if pid == "all" else get_playbook(pid).name
    if batch_id and batch_id in _BATCH_STORE:
        name = f"{name} (Batch: {len(_BATCH_STORE[batch_id])} targets)"
    query = request.query_string.decode()
    return render_template(
        "run.html",
        pid=pid,
        name=name,
        params=params,
        query=query,
        proxy_active=_is_transparent_active(),
    )


@app.route("/stream")
def stream():
    pid = request.args.get("pid", "")
    batch_id = request.args.get("batch_id", "")
    params = _params_from_request()
    config = app.config.get("RAGNAROK_CONFIG", {})

    if pid == "all":
        books = [pb for pb in list_playbooks() if pb.category == "onion"]
    else:
        pb = get_playbook(pid)
        if pb is None:
            abort(404)
        books = [pb]

    targets = _BATCH_STORE.get(batch_id) if batch_id else None

    def generate():
        if targets:
            for idx, target_url in enumerate(targets, 1):
                t_params = dict(params)
                t_params["onion_url"] = target_url
                for pb in books:
                    yield _sse({"kind": "book_start", "name": f"[{idx}/{len(targets)}] {pb.name} — {target_url}", "id": pb.id})
                    try:
                        for event in run_playbook(pb, t_params, config):
                            yield _sse(event)
                    except Exception as e:
                        yield _sse({"kind": "run_end", "playbook": pb.id, "status": "error", "error": str(e)})
        else:
            for pb in books:
                if len(books) > 1:
                    yield _sse({"kind": "book_start", "name": pb.name, "id": pb.id})
                try:
                    for event in run_playbook(pb, params, config):
                        yield _sse(event)
                except Exception as e:
                    yield _sse({"kind": "run_end", "playbook": pb.id, "status": "error", "error": str(e)})
        yield "event: done\ndata: {}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def _sse(obj: dict) -> str:
    return f"data: {json.dumps(obj, default=str)}\n\n"


@app.route("/api/tor/stop", methods=["POST"])
def api_tor_stop():
    subprocess.run(_thorion_cmd("--stop"), capture_output=True, text=True, timeout=60)
    return redirect(url_for("index"))


@app.route("/runs/<run_name>/report")
def run_report(run_name: str):
    run_dir = _safe_run_dir(run_name)
    reports = sorted(run_dir.glob("report_*.html"))
    if not reports:
        abort(404)
    return send_from_directory(run_dir, reports[-1].name)


@app.route("/runs/<run_name>/pdf")
def run_pdf(run_name: str):
    run_dir = _safe_run_dir(run_name)
    pdfs = sorted(run_dir.glob("report_*.pdf"))
    if not pdfs:
        abort(404)
    return send_from_directory(run_dir, pdfs[-1].name, as_attachment=True,
                               download_name=f"{run_name}_audit_report.pdf")


@app.route("/runs/<run_name>/stix")
def run_stix(run_name: str):
    run_dir = _safe_run_dir(run_name)
    if not (run_dir / "stix2_bundle.json").exists():
        abort(404)
    return send_from_directory(run_dir, "stix2_bundle.json", as_attachment=True,
                               download_name=f"{run_name}_stix2.json")


@app.route("/runs/<run_name>/bundle")
def run_bundle(run_name: str):
    run_dir = _safe_run_dir(run_name)
    if not (run_dir / "evidence_bundle.zip").exists():
        abort(404)
    return send_from_directory(run_dir, "evidence_bundle.zip", as_attachment=True,
                               download_name=f"{run_name}_evidence.zip")


@app.route("/runs/<run_name>/file/<path:fname>")
def run_file(run_name: str, fname: str):
    run_dir = _safe_run_dir(run_name)
    return send_from_directory(run_dir, fname)


def _safe_run_dir(run_name: str) -> Path:
    candidate = (RUNS_DIR / run_name).resolve()
    if RUNS_DIR.resolve() not in candidate.parents and candidate != RUNS_DIR.resolve():
        abort(400)
    if not candidate.is_dir():
        abort(404)
    return candidate


@app.route("/api/playbooks")
def api_playbooks():
    return {"playbooks": [pb.to_dict() for pb in list_playbooks()]}


def create_app(config: Dict = None) -> Flask:
    if config:
        app.config["RAGNAROK_CONFIG"] = config
    return app


def serve(host: str = "127.0.0.1", port: int = 7559, config: Dict = None):
    create_app(config)
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)
