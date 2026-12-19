#!/usr/bin/env python3
"""
Ragnarok local web server.

Binds to 127.0.0.1 only and serves a UI for picking a playbook (or running all
.onion playbooks in sequence), watching live SSE progress, and browsing/downloading
forensic reports and evidence bundles.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Dict, List

from flask import (Flask, Response, abort, redirect, render_template, request,
                   send_from_directory, url_for)

from .engine import RUNS_DIR, get_playbook, list_playbooks, run_playbook
from .steps import _is_transparent_active, _thorion_cmd

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["RAGNAROK_CONFIG"] = {}


def _params_from_request() -> Dict[str, str]:
    reserved = {"pid"}
    return {k: v for k, v in request.args.items() if k not in reserved and v != ""}


def _recent_runs(limit: int = 15) -> List[Dict]:
    if not RUNS_DIR.exists():
        return []
    runs = []
    for d in sorted(RUNS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not d.is_dir():
            continue
        runs.append({
            "name": d.name,
            "has_report": bool(list(d.glob("report_*.html"))),
            "has_bundle": (d / "evidence_bundle.zip").exists(),
            "has_manifest": (d / "manifest.json").exists(),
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
    params = _params_from_request()
    if pid != "all" and get_playbook(pid) is None:
        abort(404)
    name = "All .onion playbooks" if pid == "all" else get_playbook(pid).name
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
    params = _params_from_request()
    config = app.config.get("RAGNAROK_CONFIG", {})

    if pid == "all":
        books = [pb for pb in list_playbooks() if pb.category == "onion"]
    else:
        pb = get_playbook(pid)
        if pb is None:
            abort(404)
        books = [pb]

    def generate():
        for pb in books:
            if len(books) > 1:
                yield _sse({"kind": "book_start", "name": pb.name, "id": pb.id})
            try:
                for event in run_playbook(pb, params, config):
                    yield _sse(event)
            except Exception as e:
                yield _sse({"kind": "run_end", "playbook": pb.id,
                            "status": "error", "error": str(e)})
        yield "event: done\ndata: {}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})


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
