from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
import re
import secrets
import uuid
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field as PydanticField
from sqlmodel import Field, Session, SQLModel, create_engine, select

from app import auth
from app.auth import AuthSession, AuthUser, LoginAttempt, RecoveryCode, SecurityEvent
from app.migrations import upgrade_auth_schema


DB_URL = os.getenv("DATABASE_URL", "sqlite:///./ai_holding.db")
connect_args = {"check_same_thread": False} if DB_URL.startswith("sqlite") else {}
engine = create_engine(DB_URL, connect_args=connect_args, echo=False)


class Project(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    description: str = ""
    status: str = "planned"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Agent(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    department: str
    role: str
    status: str = "inactive"
    requires_approval: bool = True


class Task(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    title: str
    project_id: int | None = None
    assigned_agent_id: int | None = None
    status: str = "queued"
    priority: str = "normal"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Event(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    level: str = "info"
    message: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SetupInput(BaseModel):
    username: str = PydanticField(min_length=3, max_length=64)
    password: str = PydanticField(min_length=12, max_length=1024)


class CodeInput(BaseModel):
    code: str = PydanticField(min_length=6, max_length=64)


class LoginInput(CodeInput):
    username: str = PydanticField(min_length=3, max_length=64)
    password: str = PydanticField(min_length=1, max_length=1024)


class RecoveryRotateInput(BaseModel):
    password: str = PydanticField(min_length=1, max_length=1024)
    code: str = PydanticField(min_length=6, max_length=6)


def get_db():
    with Session(engine) as db:
        yield db


@asynccontextmanager
async def lifespan(app: FastAPI):
    upgrade_auth_schema(engine)
    SQLModel.metadata.create_all(engine)
    with Session(engine) as db:
        if not db.exec(select(Project).where(Project.name == "ATTAR BALAD")).first():
            db.add(Project(name="ATTAR BALAD", description="پروژه اول سازمان؛ فروشگاه و کاتالوگ محصولات", status="active"))
        if not db.exec(select(Agent)).first():
            starter = [
                ("مدیر فناوری", "فناوری", "معماری و توسعه نرم‌افزار"),
                ("مدیر فروش و مشتری", "فروش", "فروشگاه، CRM و پشتیبانی"),
                ("مدیر بازاریابی", "بازاریابی", "محتوا، SEO و شبکه‌های اجتماعی"),
                ("مدیر داده و کاتالوگ", "داده", "محصولات، تصاویر و کیفیت داده"),
                ("مدیر اتوماسیون", "اتوماسیون", "اتصال ابزارها و گردش کار"),
                ("مدیر تحقیق و توسعه", "تحقیق", "ارزیابی ابزارهای رایگان و فرصت‌های فروش"),
                ("مدیر کنترل کیفیت", "کیفیت", "آزمون، امنیت و پذیرش خروجی"),
            ]
            for name, dept, role in starter:
                db.add(Agent(name=name, department=dept, role=role))
        db.commit()
    yield


app = FastAPI(
    title="AI Holding Control Center", version="0.2.0",
    docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def require_session(request: Request, db: Session = Depends(get_db)) -> tuple[AuthUser, AuthSession]:
    token = request.cookies.get(auth.SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    digest = auth.token_digest(token)
    current = db.exec(select(AuthSession).where(AuthSession.token_hash == digest)).first()
    now = datetime.now(timezone.utc)
    if not current or current.revoked_at or datetime.fromisoformat(current.expires_at) <= now:
        raise HTTPException(status_code=401, detail="Session expired or revoked.")
    user = db.get(AuthUser, current.user_id)
    if not user or not user.totp_enabled:
        raise HTTPException(status_code=401, detail="Authentication required.")
    last_seen = datetime.fromisoformat(current.last_seen_at)
    if (now - last_seen).total_seconds() >= 60:
        current.last_seen_at = now.isoformat()
        db.add(current)
        db.commit()
    return user, current


def _session_row(db: Session, user_id: int, request: Request) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc).isoformat()
    db.add(AuthSession(
        id=uuid.uuid4().hex, user_id=user_id, token_hash=auth.token_digest(token),
        created_at=now, expires_at=auth.session_expiry(), last_seen_at=now,
    ))
    auth.log_security_event(db, "auth.login_succeeded", request, user_id)
    return token


def _attempt_keys(request: Request, username: str) -> tuple[str, ...]:
    return auth.login_keys(request, username)


def _bad_login(db: Session, keys: tuple[str, ...], request: Request, user_id: Optional[int] = None):
    auth.register_failed_attempt(db, keys, request, user_id)
    raise HTTPException(status_code=401, detail="Invalid username, password, or second factor.")


@app.get("/auth/status")
def auth_status(request: Request, db: Session = Depends(get_db)):
    user = db.exec(select(AuthUser)).first()
    setup_required = user is None or not user.totp_enabled
    authenticated = False
    token = request.cookies.get(auth.SESSION_COOKIE)
    if token and not setup_required and os.getenv("AUTH_SECRET_KEY"):
        try:
            digest = auth.token_digest(token)
            row = db.exec(select(AuthSession).where(AuthSession.token_hash == digest)).first()
            authenticated = bool(row and row.revoked_at is None and datetime.fromisoformat(row.expires_at) > datetime.now(timezone.utc))
        except HTTPException:
            authenticated = False
    return {"setup_required": setup_required, "authenticated": authenticated}


@app.post("/auth/setup")
def setup_owner(body: SetupInput, request: Request, db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    auth.require_loopback(request)
    username = body.username.strip().lower()
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,64}", username):
        raise HTTPException(status_code=422, detail="Username must use 3–64 letters, digits, dots, underscores, or hyphens.")
    if len(body.password.encode("utf-8")) > 1024:
        raise HTTPException(status_code=422, detail="Password is too long.")
    keys = _attempt_keys(request, "setup")[:1]
    if auth.is_rate_limited(db, keys):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    user = db.exec(select(AuthUser)).first()
    if user and user.totp_enabled:
        raise HTTPException(status_code=409, detail="Owner setup is already complete.")
    if user and (user.username.casefold() != username.casefold() or not auth.verify_password(user.password_hash, body.password)):
        _bad_login(db, keys, request, user.id)
    secret = auth.new_totp_secret()
    encrypted = auth.encrypt_totp_secret(secret)
    password_hash = auth.hash_password(body.password)
    if user:
        user.password_hash = password_hash
        user.totp_secret = encrypted
        db.add(user)
        user_id = user.id
    else:
        user = AuthUser(username=username, password_hash=password_hash, totp_secret=encrypted, totp_enabled=False, created_at=auth.iso_now())
        db.add(user)
        db.flush()
        user_id = user.id
    auth.log_security_event(db, "auth.setup_started", request, user_id)
    db.commit()
    return {"secret": secret, "otpauth_uri": auth.provisioning_uri(secret, username), "requires_confirmation": True}


@app.post("/auth/setup/confirm")
def confirm_setup(body: CodeInput, request: Request, db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    auth.require_loopback(request)
    keys = _attempt_keys(request, "setup")[:1]
    if auth.is_rate_limited(db, keys):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    user = db.exec(select(AuthUser)).first()
    if not user or user.totp_enabled:
        raise HTTPException(status_code=409, detail="Owner setup is not awaiting confirmation.")
    secret = auth.decrypt_totp_secret(user.totp_secret)
    if not auth.verify_totp(secret, body.code):
        _bad_login(db, keys, request, user.id)
    user.totp_enabled = True
    db.add(user)
    codes = auth.make_recovery_codes()
    auth.store_recovery_codes(db, user.id, codes)
    auth.clear_attempts(db, keys)
    auth.log_security_event(db, "auth.setup_completed", request, user.id)
    db.commit()
    return {"recovery_codes": codes}


@app.post("/auth/login")
def login(body: LoginInput, request: Request, response: Response, db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    username = body.username.strip().lower()
    keys = _attempt_keys(request, username)
    if auth.is_rate_limited(db, keys):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    user = db.exec(select(AuthUser).where(AuthUser.username == username)).first()
    if not user or not user.totp_enabled:
        auth.hash_password(secrets.token_urlsafe(24))
        _bad_login(db, keys, request)
    if not auth.verify_password(user.password_hash, body.password):
        _bad_login(db, keys, request, user.id)
    secret = auth.decrypt_totp_secret(user.totp_secret)
    if not auth.verify_totp(secret, body.code) and not auth.consume_recovery_code(db, user.id, body.code):
        _bad_login(db, keys, request, user.id)
    auth.clear_attempts(db, keys)
    token = _session_row(db, user.id, request)
    db.commit()
    auth.set_session_cookie(response, token)
    return {"authenticated": True, "expires_in": auth.SESSION_SECONDS}


@app.post("/auth/logout")
def logout(request: Request, response: Response, current=Depends(require_session), db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    user, session = current
    session.revoked_at = auth.iso_now()
    db.add(session)
    auth.log_security_event(db, "auth.logout", request, user.id)
    db.commit()
    auth.clear_session_cookie(response)
    return {"authenticated": False}


@app.get("/auth/sessions")
def list_sessions(current=Depends(require_session), db: Session = Depends(get_db)):
    user, active = current
    now = datetime.now(timezone.utc).isoformat()
    rows = db.exec(select(AuthSession).where(AuthSession.user_id == user.id).order_by(AuthSession.created_at.desc())).all()
    return [{
        "id": row.id, "created_at": row.created_at, "last_seen_at": row.last_seen_at,
        "expires_at": row.expires_at, "current": row.id == active.id,
        "active": row.revoked_at is None and row.expires_at > now,
    } for row in rows]


@app.post("/auth/sessions/{session_id}/revoke")
def revoke_session(session_id: str, request: Request, response: Response, current=Depends(require_session), db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    user, active = current
    row = db.get(AuthSession, session_id)
    if not row or row.user_id != user.id:
        raise HTTPException(status_code=404, detail="Session not found.")
    if row.revoked_at is None:
        row.revoked_at = auth.iso_now()
        db.add(row)
        auth.log_security_event(db, "auth.session_revoked", request, user.id)
        db.commit()
    if row.id == active.id:
        auth.clear_session_cookie(response)
    return {"revoked": True}


@app.post("/auth/recovery-codes")
def rotate_recovery_codes(body: RecoveryRotateInput, request: Request, current=Depends(require_session), db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    user, _ = current
    keys = _attempt_keys(request, user.username)
    if auth.is_rate_limited(db, keys):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    if not auth.verify_password(user.password_hash, body.password):
        auth.register_failed_attempt(db, keys, request, user.id)
        raise HTTPException(status_code=401, detail="Invalid password or authenticator code.")
    secret = auth.decrypt_totp_secret(user.totp_secret)
    if not auth.verify_totp(secret, body.code):
        auth.register_failed_attempt(db, keys, request, user.id)
        raise HTTPException(status_code=401, detail="Invalid password or authenticator code.")
    auth.clear_attempts(db, keys)
    codes = auth.make_recovery_codes()
    auth.store_recovery_codes(db, user.id, codes)
    auth.log_security_event(db, "auth.recovery_codes_rotated", request, user.id)
    db.commit()
    return {"recovery_codes": codes}


@app.get("/api/security/events")
def security_events(current=Depends(require_session), db: Session = Depends(get_db)):
    rows = db.exec(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(100)).all()
    return rows


@app.get("/health")
def health(current=Depends(require_session)):
    return {"status": "ok", "service": "ai-holding-control-center", "version": "0.2.0"}


@app.get("/api/overview")
def overview(current=Depends(require_session), db: Session = Depends(get_db)):
    return {
        "projects": len(db.exec(select(Project)).all()),
        "agents": len(db.exec(select(Agent)).all()),
        "active_agents": len(db.exec(select(Agent).where(Agent.status == "active")).all()),
        "tasks": len(db.exec(select(Task)).all()),
        "queued_tasks": len(db.exec(select(Task).where(Task.status == "queued")).all()),
        "events": len(db.exec(select(Event)).all()),
        "owner_authority": "مالک سازمان؛ تصمیم‌گیرنده نهایی",
    }


@app.get("/api/projects")
def projects(current=Depends(require_session), db: Session = Depends(get_db)):
    return db.exec(select(Project).order_by(Project.id)).all()


@app.post("/api/projects")
def create_project(project: Project, request: Request, current=Depends(require_session), db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    project.id = None
    db.add(project)
    db.commit()
    db.refresh(project)
    db.add(Event(message=f"پروژه ایجاد شد: {project.name}"))
    db.commit()
    return project


@app.get("/api/agents")
def agents(current=Depends(require_session), db: Session = Depends(get_db)):
    return db.exec(select(Agent).order_by(Agent.id)).all()


@app.post("/api/agents")
def create_agent(agent: Agent, request: Request, current=Depends(require_session), db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    agent.id = None
    db.add(agent)
    db.commit()
    db.refresh(agent)
    db.add(Event(message=f"ایجنت ثبت شد: {agent.name}"))
    db.commit()
    return agent


@app.get("/api/tasks")
def tasks(current=Depends(require_session), db: Session = Depends(get_db)):
    return db.exec(select(Task).order_by(Task.id.desc())).all()


@app.post("/api/tasks")
def create_task(task: Task, request: Request, current=Depends(require_session), db: Session = Depends(get_db)):
    auth.require_same_origin(request)
    task.id = None
    if task.project_id and not db.get(Project, task.project_id):
        raise HTTPException(404, "پروژه پیدا نشد")
    if task.assigned_agent_id and not db.get(Agent, task.assigned_agent_id):
        raise HTTPException(404, "ایجنت پیدا نشد")
    db.add(task)
    db.commit()
    db.refresh(task)
    db.add(Event(message=f"وظیفه ثبت شد: {task.title}"))
    db.commit()
    return task


@app.get("/api/events")
def events(current=Depends(require_session), db: Session = Depends(get_db)):
    return db.exec(select(Event).order_by(Event.id.desc()).limit(100)).all()


@app.get("/", response_class=HTMLResponse)
def dashboard():
    from pathlib import Path
    return Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
