"""Native SSR browser boundary. Browser requests never carry provider credentials."""

import asyncio
import hmac
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .config import Config
from .errors import FlowError, message
from .google import GoogleTools
from .graph import Runner, gemini
from .journal import Journal, fingerprint
from .oauth import Auth360, Broker
from .salesforce import SalesforceTools
from .sessions import Grant, Session, Sessions
from .tools import MODES, Mode
from .transport import JsonTransport

ROOT = Path(__file__).parent


def create_app(
    config: Config | None = None,
    *,
    transport: JsonTransport | None = None,
    google_transport: JsonTransport | None = None,
    model: Any = None,
) -> FastAPI:
    config = config or Config.from_env()
    http = transport or JsonTransport()
    google_http = google_transport or JsonTransport()
    auth = Auth360(config, http)
    google = GoogleTools(Broker(auth), google_http)
    salesforce = SalesforceTools(config, Broker(auth), google_http)
    sessions = Sessions(config.session_seconds)
    journal = Journal(config.journal_path)
    templates = Jinja2Templates(directory=ROOT / "templates")
    secure = config.origin.startswith("https://")
    cookie = "__Host-sales-genie" if secure else "sales-genie-local"

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        yield
        await http.close()
        await google_http.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.sessions = sessions
    app.state.journal = journal
    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

    @app.middleware("http")
    async def security(request: Request, call_next: Any) -> Response:
        try:
            response: Response = await call_next(request)
        except FlowError as error:
            response = HTMLResponse(message(error), status_code=error.status)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Referrer-Policy": "strict-origin",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'; script-src 'none'; "
                "style-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                f"form-action 'self' {config.issuer}/oauth/authorize {config.auth_ui_origin}",
            }
        )
        return response

    def session_for(request: Request, *, signed: bool = False) -> Session:
        session = sessions.find(request.cookies.get(cookie))
        if not session or (signed and not session.subject):
            raise FlowError("expired_session", 401)
        session.require_current()
        return session

    async def form(
        request: Request, allowed: set[str], *, signed: bool = True
    ) -> tuple[Session, dict[str, str]]:
        session = session_for(request, signed=signed)
        if request.headers.get("origin") != config.origin:
            raise FlowError("invalid_request", 403)
        if (
            request.headers.get("content-type", "").split(";")[0]
            != "application/x-www-form-urlencoded"
        ):
            raise FlowError("invalid_request", 415)
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 32768:
                raise FlowError("invalid_request", 413)
        try:
            fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=20)
        except (ValueError, UnicodeError):
            raise FlowError("invalid_request") from None
        if set(fields) - (allowed | {"csrf"}) or any(len(value) != 1 for value in fields.values()):
            raise FlowError("invalid_request")
        values = {key: value[0] for key, value in fields.items()}
        if not hmac.compare_digest(values.get("csrf", ""), session.csrf):
            raise FlowError("invalid_request", 403)
        return session, values

    def redirect(session: Session | None = None) -> RedirectResponse:
        response = RedirectResponse("/", status_code=303)
        if session:
            response.set_cookie(
                cookie,
                session.id,
                httponly=True,
                secure=secure,
                samesite="lax",
                max_age=config.session_seconds,
                path="/",
            )
        return response

    @app.get("/health/live")
    async def live() -> dict[str, str]:
        return {"status": "live"}

    @app.get("/health/ready")
    async def ready() -> JSONResponse:
        configured = config.model_configured or model is not None
        return JSONResponse(
            {"status": "configured" if configured else "model_unconfigured"},
            status_code=200 if configured else 503,
        )

    @app.get("/")
    async def home(request: Request) -> Response:
        session = sessions.find(request.cookies.get(cookie)) or sessions.new()
        runner = session.runner
        pending = runner.pending() if runner else None
        messages = runner.snapshot().get("messages", []) if runner else []
        visible = []
        for msg in messages:
            if msg.type in {"human", "ai"} and msg.content:
                content = (
                    msg.content
                    if isinstance(msg.content, str)
                    else " ".join(
                        item.get("text", "") for item in msg.content if isinstance(item, dict)
                    )
                )
                visible.append(
                    {"role": "You" if msg.type == "human" else "Sales Genie", "text": content}
                )
        notice, session.notice = session.notice, ""
        response = templates.TemplateResponse(
            request=request,
            name="chat.html",
            context={
                "session": session,
                "signup_url": config.signup_url,
                "messages": visible,
                "pending": pending,
                "notice": notice,
                "configured": config.model_configured or model is not None,
                "unknown": journal.unknown(fingerprint([config.issuer, session.subject]))
                if session.subject
                else [],
            },
        )
        response.set_cookie(
            cookie,
            session.id,
            httponly=True,
            secure=secure,
            samesite="lax",
            max_age=config.session_seconds,
            path="/",
        )
        return response

    @app.post("/login")
    async def login(request: Request) -> Response:
        session, _ = await form(request, set(), signed=False)
        async with session.lock:
            return RedirectResponse(await auth.start(session, "login"), status_code=303)

    @app.get("/callback")
    async def callback(request: Request) -> Response:
        session = session_for(request)
        async with session.lock:
            fields = request.query_params
            if any(len(fields.getlist(key)) != 1 for key in fields) or set(fields) - {
                "state",
                "code",
                "error",
                "error_description",
                "iss",
            }:
                raise FlowError("invalid_callback")
            if fields.get("iss", config.issuer) != config.issuer:
                raise FlowError("invalid_callback")
            runner = session.runner
            pending = runner.pending() if runner else None
            digest = pending["operation"]["digest"] if pending else ""
            try:
                if fields.get("error") == "login_required" and "code" not in fields:
                    return RedirectResponse(
                        await auth.restart_authentication(session, fields.get("state", ""), digest),
                        status_code=303,
                    )
                oauth, subject, tokens = await auth.callback(
                    session,
                    fields.get("state", ""),
                    None if "error" in fields else fields.get("code", ""),
                    digest=digest,
                )
                if oauth.kind == "login":
                    sessions.discard(session)
                    session = sessions.new(subject)
                    session.login_tokens = tokens
                else:
                    session.grants[oauth.kind] = Grant(tokens, oauth.scopes)
                    if not runner or not pending:
                        raise FlowError("expired_task")
                    await runner.resume(
                        pending["operation"]["id"],
                        digest,
                        connect_share_email=oauth.share_email,
                    )
            except FlowError as error:
                session.notice = message(error)
            return redirect(session)

    @app.post("/chat")
    async def chat(request: Request) -> Response:
        session, fields = await form(request, {"text", "mode", "share_email"})
        async with session.lock:
            try:
                if fields.get("mode", "auto") not in MODES or fields.get("mode") == "read":
                    raise FlowError("invalid_request")
                if session.runner is None:
                    session.runner = Runner(
                        config,
                        session,
                        google,
                        journal,
                        model or (gemini(config) if config.model_configured else None),
                        salesforce,
                    )
                await asyncio.wait_for(
                    session.runner.start(
                        fields.get("text", ""),
                        cast(Mode, fields.get("mode", "auto")),
                        share_email=fields.get("share_email") == "yes",
                    ),
                    timeout=90,
                )
            except FlowError as error:
                session.notice = message(error)
            except TimeoutError:
                session.notice = (
                    "The task timed out. Inspect your mailbox if a write was in progress."
                )
            return redirect()

    @app.post("/connect")
    async def connect(request: Request) -> Response:
        session, fields = await form(request, {"operation", "digest"})
        async with session.lock:
            runner = session.runner
            pending = runner.pending() if runner else None
            if not pending or pending.get("kind") != "connect":
                raise FlowError("expired_task")
            operation = pending["operation"]
            runner.current(operation)
            if (
                fields.get("operation") != operation["id"]
                or fields.get("digest") != operation["digest"]
            ):
                raise FlowError("expired_task")
            url = await auth.start(
                session,
                pending["service"],
                digest=operation["digest"],
                scopes=frozenset(pending["scopes"]),
                expires=operation["expires"],
                share_email=operation["name"] in {"gmail_search", "gmail_read"},
            )
            return RedirectResponse(url, status_code=303)

    @app.post("/confirm")
    async def confirm(request: Request) -> Response:
        session, fields = await form(request, {"operation", "digest"})
        async with session.lock:
            if not session.runner:
                raise FlowError("review_expired")
            try:
                await session.runner.resume(
                    fields.get("operation", ""), fields.get("digest", ""), confirm=True
                )
            except FlowError as error:
                session.notice = message(error)
            return redirect()

    @app.post("/share-email")
    async def share_email(request: Request) -> Response:
        session, fields = await form(request, {"operation", "digest"})
        async with session.lock:
            if not session.runner:
                raise FlowError("expired_task")
            try:
                await session.runner.resume(
                    fields.get("operation", ""), fields.get("digest", ""), share_email=True
                )
            except FlowError as error:
                session.notice = message(error)
            return redirect()

    @app.post("/cancel")
    async def cancel(request: Request) -> Response:
        session, _ = await form(request, set())
        async with session.lock:
            if session.runner:
                await session.runner.cancel()
            return redirect()

    @app.post("/acknowledge")
    async def acknowledge(request: Request) -> Response:
        session, fields = await form(request, {"operation", "inspected"})
        if fields.get("inspected") != "yes":
            raise FlowError("invalid_request")
        journal.acknowledge(
            fields.get("operation", ""), fingerprint([config.issuer, session.subject])
        )
        return redirect()

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        session, _ = await form(request, set())
        sessions.discard(session)
        await auth.revoke(session)
        response = redirect()
        response.delete_cookie(cookie, path="/")
        return response

    return app
