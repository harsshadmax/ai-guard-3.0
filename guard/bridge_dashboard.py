"""Render dashboard for live MCP activity and operator reviews."""
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Literal
import hashlib
import os
import re
import secrets
import sqlite3
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Path as RoutePath
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field


ASSETS = Path(__file__).resolve().parent.parent / "dashboard"
TOOLS = Literal["task_files", "read_file", "write_file", "run_login_test"]
VERDICTS = Literal["ALLOW", "ASK", "BLOCK"]


class ReviewIn(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    preview: str = Field(max_length=3500)
    expires: float = Field(allow_inf_nan=False)


class Decision(BaseModel):
    state: Literal["approved", "denied"]


class Outcome(BaseModel):
    state: Literal["executed", "blocked"]


class Event(BaseModel):
    tool: TOOLS
    decision: VERDICTS


def create_app(gateway_key: str, operator_key: str, database: Path):
    if (gateway_key == operator_key or any(not re.fullmatch(r"[!-~]{32,256}", key)
                                          for key in (gateway_key, operator_key))):
        raise ValueError("Configure distinct, high-entropy bridge gateway and operator keys.")

    def connect():
        conn = sqlite3.connect(database, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    @asynccontextmanager
    async def lifespan(_app):
        database.parent.mkdir(parents=True, exist_ok=True)
        with closing(connect()) as conn, conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS reviews (
                    id TEXT PRIMARY KEY, path TEXT NOT NULL, preview TEXT NOT NULL,
                    expires REAL NOT NULL, state TEXT NOT NULL, outcome TEXT
                );
                CREATE TABLE IF NOT EXISTS calls (
                    id INTEGER PRIMARY KEY, tool TEXT NOT NULL, decision TEXT NOT NULL,
                    at REAL NOT NULL
                );
            """)
        yield

    def auth(key):
        expected = hashlib.sha256(f"Bearer {key}".encode()).digest()

        def require(authorization: str = Header(default="")):
            digest = hashlib.sha256(authorization.encode()).digest()
            if not secrets.compare_digest(expected, digest):
                raise HTTPException(401, "Invalid bridge credentials")

        return Depends(require)

    gateway = auth(gateway_key)
    operator = auth(operator_key)
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
                  telemetry={"tracing": False, "metrics": False, "logs": False})

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )
        return response

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/")
    def dashboard():
        return FileResponse(ASSETS / "templates" / "bridge.html", media_type="text/html")

    @app.get("/bridge.css")
    def stylesheet():
        return FileResponse(ASSETS / "static" / "app.css", media_type="text/css")

    @app.get("/bridge.js")
    def script():
        return FileResponse(ASSETS / "static" / "bridge.js", media_type="text/javascript")

    @app.put("/bridge/gateway/reviews/{review_id}", dependencies=[gateway])
    def upsert_review(body: ReviewIn, review_id: str = RoutePath(pattern=r"^[A-Za-z0-9_-]{8,96}$")):
        now = time.time()
        if not now < body.expires <= now + 3600:
            raise HTTPException(409, "Review expired or invalid")
        with closing(connect()) as conn, conn:
            conn.execute("INSERT OR IGNORE INTO reviews VALUES (?, ?, ?, ?, 'pending', NULL)",
                         (review_id, body.path, body.preview, body.expires))
            row = conn.execute("SELECT path, preview, expires, state FROM reviews WHERE id=?", (review_id,)).fetchone()
            if (row["path"], row["preview"], row["expires"]) != (body.path, body.preview, body.expires):
                raise HTTPException(409, "Review metadata changed")
            return {"state": row["state"]}

    @app.put("/bridge/gateway/reviews/{review_id}/outcome", dependencies=[gateway])
    def outcome(review_id: str, body: Outcome):
        with closing(connect()) as conn, conn:
            updated = conn.execute("""UPDATE reviews SET outcome=? WHERE id=? AND outcome IS NULL
                 AND ((state='approved') OR (state='denied' AND ?='blocked'))""",
                                   (body.state, review_id, body.state))
            if not updated.rowcount:
                raise HTTPException(409, "Review outcome unavailable")
        return {"state": body.state}

    @app.post("/bridge/gateway/events", dependencies=[gateway])
    def append_call(body: Event):
        with closing(connect()) as conn, conn:
            conn.execute("INSERT INTO calls(tool, decision, at) VALUES (?, ?, ?)",
                         (body.tool, body.decision, time.time()))
        return {"status": "ok"}

    @app.get("/bridge/operator/feed", dependencies=[operator])
    def feed():
        with closing(connect()) as conn:
            reviews = conn.execute("""SELECT id, path, preview, expires,
                CASE WHEN expires<=? AND outcome IS NULL THEN 'expired' ELSE state END AS state,
                outcome FROM reviews ORDER BY rowid DESC LIMIT 100""", (time.time(),)).fetchall()
            calls = conn.execute("SELECT tool, decision, at FROM calls ORDER BY id DESC LIMIT 100").fetchall()
        return {"reviews": [dict(row) for row in reviews], "calls": [dict(row) for row in calls]}

    @app.post("/bridge/operator/reviews/{review_id}", dependencies=[operator])
    def decide(review_id: str, body: Decision):
        with closing(connect()) as conn, conn:
            updated = conn.execute("UPDATE reviews SET state=? WHERE id=? AND expires>? AND state='pending'",
                                   (body.state, review_id, time.time()))
            if not updated.rowcount:
                raise HTTPException(409, "Review was decided or expired")
        return {"state": body.state}

    return app


def render_app():
    return create_app(os.environ["SHADOWRUN_BRIDGE_GATEWAY_KEY"], os.environ["SHADOWRUN_BRIDGE_OPERATOR_KEY"],
                      Path(os.environ.get("SHADOWRUN_BRIDGE_DB", "/tmp/shadowrun-bridge.sqlite3")))
