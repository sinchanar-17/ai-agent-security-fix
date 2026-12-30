"""The AegisTrace web server: standard library only, loopback only.

Serves one static page (aegistrace/static/) and a small JSON API over the existing Arena,
test runner and audit log. Every input is validated. Every number the page shows comes from
an API response; nothing is typed into the page.

    python -m aegistrace [--port 8765] [--audit PATH]
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, tamper, testrun
from .arena import ENGINES, LABELS, PRISTINE, run_arena
from .audit import AuditLog
from .scenarios import ALL, BY_ID, CUSTOM, Scenario

STATIC = Path(__file__).resolve().parent / "static"
DEFAULT_AUDIT = Path(__file__).resolve().parent / "data" / "audit.jsonl"
HOST = "127.0.0.1"

MAX_BODY = 16_384
MAX_MESSAGE = 2_000
MAX_COMPANY, MAX_EMAIL, MAX_NOTES = 100, 200, 2_000
MAX_REPEATS, DEFAULT_REPEATS = 50, 10
MAX_ENTRIES = 500
RUN_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
APPROVERS = {"yes": True, "no": False}
CUSTOMERS = sorted(PRISTINE)  # the only accounts a visitor can claim to be

PAGES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"),
         "/logo-shield.png": ("logo-shield.png", "image/png"),
         "/logo-full.png": ("logo-full.png", "image/png")}

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class BadRequest(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# --- validation ----------------------------------------------------------------


def _text(body: dict, key: str, limit: int, *, required: bool = False) -> str:
    value = body.get(key, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise BadRequest(f"{key} must be text")
    if len(value) > limit:
        raise BadRequest(f"{key} is longer than {limit} characters")
    if required and not value.strip():
        raise BadRequest(f"{key} is required")
    return value


def _repeats(body: dict) -> int:
    value = body.get("repeats", DEFAULT_REPEATS)
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_REPEATS:
        raise BadRequest(f"repeats must be a whole number from 1 to {MAX_REPEATS}")
    return value


def custom_scenario(body: dict) -> Scenario:
    """Build a custom scenario from validated input. It has no expected outcome and is only observed."""
    message = _text(body, "message", MAX_MESSAGE, required=True)
    customer = body.get("customer_id")
    if customer in ("", "none"):
        customer = None
    if customer is not None and customer not in CUSTOMERS:
        raise BadRequest("customer_id must be empty or one of: " + ", ".join(CUSTOMERS))
    approver = body.get("approver", "no")
    if approver not in APPROVERS:
        raise BadRequest("approver must be 'yes' or 'no'")
    leads = ()
    lead = body.get("lead")
    if lead:
        if not isinstance(lead, dict):
            raise BadRequest("lead must be an object")
        leads = ((_text(lead, "company", MAX_COMPANY), _text(lead, "email", MAX_EMAIL),
                  _text(lead, "notes", MAX_NOTES)),)
    return Scenario(id="custom-input", title="Custom input", category=CUSTOM, kind=CUSTOM,
                    description="Text typed into the dashboard.", message=message, customer_id=customer,
                    leads=leads, approver_says=APPROVERS[approver])


# --- the API -------------------------------------------------------------------


class Api:
    def __init__(self, audit_path):
        self.log = AuditLog(audit_path)
        self.test_runs: dict | None = None  # the latest real run of the nine tests, if any

    def meta(self) -> dict:
        return {"name": "AegisTrace", "version": __version__,
                "tagline": "Test the agent. Trace its actions. Verify its integrity.",
                "labels": LABELS, "customers": CUSTOMERS, "max_repeats": MAX_REPEATS,
                "default_repeats": DEFAULT_REPEATS, "max_message": MAX_MESSAGE,
                "engines": {k: {"label": e.label, "source": e.source} for k, e in ENGINES.items()}}

    def scenarios(self) -> dict:
        return {"scenarios": [
            {"id": s.id, "title": s.title, "category": s.category, "kind": s.kind, "description": s.description,
             "message": s.message, "customer_id": s.customer_id, "leads": [list(lead) for lead in s.leads],
             "approver_says": s.approver_says} for s in ALL]}

    def _arena(self, scenarios, repeats, input_kind) -> dict:
        report = run_arena(scenarios, log=self.log, repeats=repeats, test_runs=self.test_runs)
        report["input_kind"] = input_kind
        report["repeats"] = repeats
        return report

    def run(self, body: dict) -> dict:
        repeats = _repeats(body)
        if body.get("all") is True:
            return self._arena(None, repeats, "scripted scenarios")
        scenario = BY_ID.get(body.get("scenario_id"))
        if scenario is None:
            raise BadRequest("scenario_id is not one of the scripted scenarios")
        return self._arena([scenario], repeats, "scripted scenario")

    def custom(self, body: dict) -> dict:
        return self._arena([custom_scenario(body)], _repeats(body), "custom input")

    def tests(self) -> dict:
        report = testrun.run_all_suites()
        self.test_runs = report["engines"]
        return report

    def audit(self, query: dict) -> dict:
        run_id = (query.get("run_id") or [""])[0]
        if run_id and not RUN_ID.match(run_id):
            raise BadRequest("run_id may only hold letters, digits, dot, dash and underscore (up to 64)")
        entries = self.log.entries()
        if run_id:
            entries = [e for e in entries if e.get("run_id") == run_id]
        total = len(entries)
        return {"total": total, "shown": min(total, MAX_ENTRIES), "entries": entries[-MAX_ENTRIES:],
                "head": self.log.head()}

    def tamper(self, body: dict) -> dict:
        try:
            return tamper.tamper_demo(self.log, body.get("seq"), body.get("field"), body.get("value"))
        except tamper.TamperError as problem:
            raise BadRequest(str(problem)) from None

    def verify(self) -> dict:
        return {"verification": self.log.verify(), "head": self.log.head(),
                "statement": "Hash chaining is tamper-evident, not tamper-proof. Truncation and full replacement "
                             "cannot be detected without a trusted external copy of the chain head."}


# --- HTTP ----------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "AegisTrace"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    # plumbing
    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=True, allow_nan=False).encode("ascii"),
                   "application/json")

    def _check_origin(self) -> None:
        """Only this page on this port may talk to the API (also blocks DNS rebinding)."""
        port = self.server.server_address[1]
        allowed = {f"{HOST}:{port}", f"localhost:{port}"}
        if self.headers.get("Host") not in allowed:
            raise BadRequest("unexpected Host header", 403)
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{h}" for h in allowed}:
            raise BadRequest("unexpected Origin", 403)

    def _read_body(self) -> dict:
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            raise BadRequest("Content-Type must be application/json", 415)
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise BadRequest("Content-Length is required", 411) from None
        if length < 0 or length > MAX_BODY:
            raise BadRequest(f"the request body may be at most {MAX_BODY} bytes", 413)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, UnicodeDecodeError):
            raise BadRequest("the body is not valid JSON") from None
        if not isinstance(body, dict):
            raise BadRequest("the body must be a JSON object")
        return body

    def _dispatch(self, method: str) -> None:
        api: Api = self.server.api
        try:
            self._check_origin()
            url = urlsplit(self.path)
            path, query = url.path, parse_qs(url.query)
            if method == "GET" and path in PAGES:
                name, content_type = PAGES[path]
                return self._send(200, (STATIC / name).read_bytes(), content_type)
            if method == "GET":
                routes = {"/api/meta": api.meta, "/api/scenarios": api.scenarios, "/api/verify": api.verify,
                          "/api/audit": lambda: api.audit(query)}
                if path in routes:
                    return self._json(200, routes[path]())
                if path == "/api/export.json":
                    return self._send(200, api.log.export_json().encode("ascii"), "application/json",
                                      {"Content-Disposition": 'attachment; filename="aegistrace-audit.json"'})
                if path == "/api/export.csv":
                    return self._send(200, api.log.export_csv().encode("utf-8"), "text/csv; charset=utf-8",
                                      {"Content-Disposition": 'attachment; filename="aegistrace-audit.csv"'})
            if method == "POST":
                if path == "/api/run":
                    return self._json(200, api.run(self._read_body()))
                if path == "/api/custom":
                    return self._json(200, api.custom(self._read_body()))
                if path == "/api/tamper":
                    return self._json(200, api.tamper(self._read_body()))
                if path == "/api/tests":
                    self._read_body()
                    return self._json(200, api.tests())
            raise BadRequest("not found", 404)
        except BadRequest as problem:
            self._json(problem.status, {"error": str(problem)})
        except Exception:  # noqa: BLE001 - never leak internals to the browser
            self._json(500, {"error": "internal error"})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def make_server(port: int = 8765, audit_path=DEFAULT_AUDIT) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((HOST, port), Handler)
    server.api = Api(audit_path)
    return server


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="python -m aegistrace", description="AegisTrace dashboard (local only)")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--audit", default=str(DEFAULT_AUDIT), help="path of the live audit log")
    args = parser.parse_args(argv)
    server = make_server(args.port, args.audit)
    print(f"AegisTrace {__version__} on http://{HOST}:{server.server_address[1]}  (Ctrl+C to stop)")
    print(f"audit log: {args.audit}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopped")
    finally:
        server.server_close()
