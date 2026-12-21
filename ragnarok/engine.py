#!/usr/bin/env python3
"""
Ragnarok playbook engine.

A playbook is an ordered list of steps described in YAML. Each step names a
handler via `uses` (e.g. "onion.reachability"), optional `with` parameters, and
an optional `when` guard. Steps run in order and share a mutable `context`
dict, so one step can hand a value (such as a leaked clearnet IP) to the next.

The engine is deliberately dependency-light: it templates `{{ params.x }}` and
`{{ context.y }}` placeholders, evaluates simple `when` truthiness guards, and
streams structured events so a web UI can show progress live.
"""

from __future__ import annotations

import re
import json
import time
import traceback
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

import yaml

# Base directory for a run's evidence/report output.
RAGNAROK_HOME = Path.home() / ".ragnarok"
RUNS_DIR = RAGNAROK_HOME / "runs"
PLAYBOOKS_DIR = Path(__file__).resolve().parent / "playbooks"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class StepResult:
    """Outcome of a single step."""
    status: str = "ok"            # ok | warn | skipped | error
    summary: str = ""             # one-line human summary
    data: Dict[str, Any] = field(default_factory=dict)   # merged into context
    artifacts: List[str] = field(default_factory=list)   # file paths written
    logs: List[str] = field(default_factory=list)        # detail lines


@dataclass
class Playbook:
    """A parsed playbook definition."""
    id: str
    name: str
    description: str = ""
    category: str = "onion"
    requires_root: bool = False
    params: List[Dict[str, Any]] = field(default_factory=list)
    steps: List[Dict[str, Any]] = field(default_factory=list)
    source_path: Optional[str] = None

    @classmethod
    def from_file(cls, path: Path) -> "Playbook":
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        pid = raw.get("id") or path.stem
        return cls(
            id=pid,
            name=raw.get("name", pid),
            description=raw.get("description", ""),
            category=raw.get("category", "onion"),
            requires_root=bool(raw.get("requires_root", False)),
            params=raw.get("params", []) or [],
            steps=raw.get("steps", []) or [],
            source_path=str(path),
        )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["step_count"] = len(self.steps)
        return d


# ---------------------------------------------------------------------------
# Step registry
# ---------------------------------------------------------------------------

_REGISTRY: Dict[str, Callable[["RunContext", Dict[str, Any]], StepResult]] = {}


def step(name: str):
    """Decorator registering a step handler under `name`."""
    def _wrap(fn):
        _REGISTRY[name] = fn
        return fn
    return _wrap


def registered_steps() -> List[str]:
    return sorted(_REGISTRY)


# ---------------------------------------------------------------------------
# Run context
# ---------------------------------------------------------------------------

class RunContext:
    """Shared state for a single playbook run."""

    def __init__(self, playbook: Playbook, params: Dict[str, Any],
                 run_dir: Path, config: Optional[Dict[str, Any]] = None):
        self.playbook = playbook
        self.params = params or {}
        self.context: Dict[str, Any] = {}
        self.run_dir = run_dir
        self.evidence_dir = run_dir / "evidence"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.config = config or {}
        self.started = datetime.now().isoformat()

    def log(self, msg: str):
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
        with open(self.run_dir / "run.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")
        return line


# ---------------------------------------------------------------------------
# Templating and guards
# ---------------------------------------------------------------------------

_TEMPLATE_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}")


def _resolve_path(dotted: str, scope: Dict[str, Any]) -> Any:
    cur: Any = scope
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def render(value: Any, scope: Dict[str, Any]) -> Any:
    """Recursively render {{ dotted.path }} placeholders in strings."""
    if isinstance(value, str):
        # Whole-string single placeholder keeps the native type.
        m = _TEMPLATE_RE.fullmatch(value.strip())
        if m:
            return _resolve_path(m.group(1), scope)

        def _sub(match):
            resolved = _resolve_path(match.group(1), scope)
            return "" if resolved is None else str(resolved)
        return _TEMPLATE_RE.sub(_sub, value)
    if isinstance(value, dict):
        return {k: render(v, scope) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, scope) for v in value]
    return value


def evaluate_when(expr: Any, scope: Dict[str, Any]) -> bool:
    """Evaluate a `when` guard. Supported forms:

    - omitted / None / "" -> always run
    - "context.leaked_ip" -> run if that path is truthy
    - "not context.leaked_ip" -> run if that path is falsy
    - "a and b" -> run if every `and`-separated clause is truthy
    """
    if expr in (None, "", True):
        return True
    if expr is False:
        return False
    if isinstance(expr, str):
        clauses = [c.strip() for c in re.split(r"\s+and\s+", expr.strip(), flags=re.IGNORECASE)]
        for clause in clauses:
            negate = False
            e = clause
            if e.lower().startswith("not "):
                negate = True
                e = e[4:].strip()
            val = _resolve_path(e, scope)
            if isinstance(val, str):
                truthy = val.strip().lower() not in ("", "0", "false", "no", "off", "none")
            else:
                truthy = bool(val)
            if (not truthy) if negate else (not truthy and False):
                pass
            res = (not truthy) if negate else truthy
            if not res:
                return False
        return True
    return bool(expr)


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

def list_playbooks() -> List[Playbook]:
    books: List[Playbook] = []
    if PLAYBOOKS_DIR.exists():
        for p in sorted(PLAYBOOKS_DIR.glob("*.y*ml")):
            try:
                books.append(Playbook.from_file(p))
            except Exception:
                continue
    return books


def get_playbook(pid: str) -> Optional[Playbook]:
    for pb in list_playbooks():
        if pb.id == pid:
            return pb
    return None


def _new_run_dir(pid: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = RUNS_DIR / f"{stamp}_{pid}"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def run_playbook(playbook: Playbook, params: Dict[str, Any],
                 config: Optional[Dict[str, Any]] = None) -> Iterator[Dict[str, Any]]:
    """Execute a playbook, yielding event dicts as it progresses.

    Event kinds: run_start, step_start, step_end, run_end.
    The generator is the single source of truth; callers (CLI or web SSE)
    just render the events.
    """
    # Import here so importing the engine never pulls in network/stem deps.
    from . import steps as _steps  # noqa: F401  (registers handlers)

    run_dir = _new_run_dir(playbook.id)
    ctx = RunContext(playbook, params, run_dir, config)

    yield {
        "kind": "run_start",
        "playbook": playbook.id,
        "name": playbook.name,
        "run_dir": str(run_dir),
        "total_steps": len(playbook.steps),
        "started": ctx.started,
    }
    ctx.log(f"Run started: {playbook.name} ({playbook.id})")

    had_error = False
    for idx, raw_step in enumerate(playbook.steps):
        scope = {"params": ctx.params, "context": ctx.context}
        uses = raw_step.get("uses", "")
        name = raw_step.get("name", uses)
        when = raw_step.get("when")

        if not evaluate_when(when, scope):
            msg = ctx.log(f"Step skipped (guard not met): {name}")
            yield {"kind": "step_start", "index": idx, "name": name, "uses": uses}
            yield {
                "kind": "step_end", "index": idx, "name": name, "uses": uses,
                "status": "skipped", "summary": f"Skipped: condition '{when}' not met",
                "logs": [msg], "artifacts": [], "data": {},
            }
            continue

        with_params = render(raw_step.get("with", {}) or {}, scope)

        yield {"kind": "step_start", "index": idx, "name": name, "uses": uses}
        ctx.log(f"Step start: {name} [{uses}]")

        handler = _REGISTRY.get(uses)
        if handler is None:
            had_error = True
            yield {
                "kind": "step_end", "index": idx, "name": name, "uses": uses,
                "status": "error", "summary": f"Unknown step handler: {uses}",
                "logs": [f"No registered handler named '{uses}'"],
                "artifacts": [], "data": {},
            }
            continue

        start = time.time()
        try:
            result = handler(ctx, with_params)
            if not isinstance(result, StepResult):
                result = StepResult(status="ok", summary=str(result))
        except Exception as e:  # a step must never crash the whole run
            result = StepResult(
                status="error",
                summary=f"{type(e).__name__}: {e}",
                logs=traceback.format_exc().splitlines()[-6:],
            )

        # Merge produced data into the shared context.
        if result.data:
            ctx.context.update(result.data)
        if result.status == "error":
            had_error = True

        for line in result.logs:
            ctx.log(f"  {line}")
        ctx.log(f"Step end: {name} -> {result.status} ({round(time.time()-start,2)}s)")

        yield {
            "kind": "step_end", "index": idx, "name": name, "uses": uses,
            "status": result.status, "summary": result.summary,
            "logs": result.logs, "artifacts": result.artifacts,
            "data": result.data, "elapsed": round(time.time() - start, 2),
        }

    # Persist the final context snapshot for the report step / debugging.
    try:
        with open(run_dir / "context.json", "w", encoding="utf-8") as f:
            json.dump(ctx.context, f, indent=2, default=str)
    except Exception:
        pass

    yield {
        "kind": "run_end",
        "playbook": playbook.id,
        "run_dir": str(run_dir),
        "status": "error" if had_error else "ok",
        "ended": datetime.now().isoformat(),
    }
    ctx.log(f"Run ended: {'error' if had_error else 'ok'}")
