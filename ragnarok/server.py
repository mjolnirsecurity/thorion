#!/usr/bin/env python3
"""
Ragnarok local web server.

Binds to 127.0.0.1 only and serves a small UI for picking a playbook (or
running them all) and watching the run stream live via Server-Sent Events.
Runs are executed by ragnarok.engine; this module is just the HTTP surface.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict

from flask import (Flask, Response, abort, render_template, request,
                   send_from_directory, url_for)

from .engine import (RUNS_DIR, Playbook, get_playbook, list_playbooks,
                     run_playbook)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["RAGNAROK_CONFIG"] = {}


def _params_from_request() -> Dict[str, str]:
    """Collect playbook params from the query string (minus control keys)."""
    reserved = {"pid"}
    return {k: v for k, v in request.args.items() if k not in reserved and v != ""}


@app.route("/")
def index():
    return render_template("index.html", playbooks=list_playbooks())


@app.route("/playbook/<pid>")
def playbook_form(pid: str):
    pb = get_playbook(pid)
    if pb is None:
        abort(404)
    return render_template("playbook.html", pb=pb, prefill=_params_from_request())


@app.route("/run")
def run_page():
    """Render the live-run page. Actual work streams from /stream."""
    pid = request.args.get("pid", "")
    params = _params_from_request()
    if pid != "all" and get_playbook(pid) is None:
        abort(404)
    name = "All playbooks" if pid == "all" else get_playbook(pid).name
    query = request.query_string.decode()
    return render_template("run.html", pid=pid, name=name, params=params, query=query)


@app.route("/stream")
def stream():
    """Server-Sent Events stream of run events."""
    pid = request.args.get("pid", "")
    params = _params_from_request()
    config = app.config.get("RAGNAROK_CONFIG", {})

    if pid == "all":
        books = list_playbooks()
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
            except Exception as e:  # never break the stream
                yield _sse({"kind": "run_end", "playbook": pb.id,
                            "status": "error", "error": str(e)})
        yield "event: done\ndata: {}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})


def _sse(obj: dict) -> str:
    return f"data: {json.dumps(obj, default=str)}\n\n"


@app.route("/runs/<run_name>/report")
def run_report(run_name: str):
    run_dir = _safe_run_dir(run_name)
    reports = sorted(run_dir.glob("report_*.html"))
    if not reports:
        abort(404)
    return send_from_directory(run_dir, reports[-1].name)


@app.route("/runs/<run_name>/file/<path:fname>")
def run_file(run_name: str, fname: str):
    run_dir = _safe_run_dir(run_name)
    return send_from_directory(run_dir, fname)


def _safe_run_dir(run_name: str) -> Path:
    # Prevent path traversal: resolved path must stay under RUNS_DIR.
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
    # threaded=True so the SSE stream and the report fetch can overlap.
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)
