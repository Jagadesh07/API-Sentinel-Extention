"""FastAPI app that orchestrates deterministic API-Sentinel checks."""
from collections import Counter
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
try:
    from dotenv import load_dotenv
    for _env_candidate in [Path(__file__).resolve().parents[2] / ".env", Path.cwd() / ".env"]:
        if _env_candidate.is_file():
            load_dotenv(_env_candidate)
            break
except Exception:
    pass
from urllib.parse import urlencode, urljoin, urlparse
from typing import Optional
from fastapi import Depends, FastAPI, HTTPException, Header, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
import httpx
from google.auth.transport.requests import Request as GoogleRequest
from google.auth.exceptions import GoogleAuthError
from google.oauth2 import id_token
from pydantic import BaseModel
from sqlalchemy.orm import Session
import asyncio
from typing import Any
from .analyzers import contract_findings, load_spec, security_findings, source_consumers
from .storage import history, initialize, save, filter_history, get_scan
from .runtime import compare_get
from .discovery import discover_api, extract_endpoints, is_target_allowed
from .spec_analyzer import analyze_specification
from .input_generator import generate_all_inputs
from .dependencies import detect_dependencies, generate_stateful_sequences
from .fuzzer import run_fuzzing_suite
from .reconciliation import reconcile_spec_with_runtime
from .drift import analyze_version_drift
from .correlation import correlate_all_findings
from .db import (
    APP_VERSION,
    VaultConfigurationError,
    VaultDatabaseUnavailableError,
    database_health,
    dispose_engine,
    get_db,
)
from .rate_limit import RateLimitExceeded, vault_rate_limiter
from . import vault
from . import vault_service

cancellation_event = asyncio.Event()

@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize()
    try:
        yield
    finally:
        dispose_engine()

app = FastAPI(title="API-Sentinel", version=APP_VERSION, lifespan=lifespan)
cors_origins = [origin.strip() for origin in os.getenv("API_SENTINEL_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if origin.strip()]
app.add_middleware(CORSMiddleware, allow_origins=cors_origins, allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def vault_security_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/vault") or request.url.path.startswith("/health"):
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.exception_handler(VaultConfigurationError)
def handle_vault_config_error(_request: Request, exc: VaultConfigurationError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"detail": str(exc)}, headers={"Cache-Control": "no-store, private"})


@app.exception_handler(VaultDatabaseUnavailableError)
def handle_vault_db_unavailable(_request: Request, exc: VaultDatabaseUnavailableError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"detail": str(exc)}, headers={"Cache-Control": "no-store, private"})


@app.exception_handler(RateLimitExceeded)
def handle_rate_limit(_request: Request, exc: RateLimitExceeded) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"detail": str(exc)},
        headers={"Retry-After": str(exc.retry_after_seconds), "Cache-Control": "no-store, private"},
    )

class ScanRequest(BaseModel):
    old_spec: str
    new_spec: str
    source_dir: Optional[str] = None

class RuntimeRequest(BaseModel):
    old_url: str
    new_url: str

class Credentials(BaseModel):
    username: str
    password: str

class ApiKeyCreate(BaseModel):
    provider: str
    name: str
    api_key: str
    description: str = ""
    environment: str = "production"
    expiry_date: Optional[str] = None
    scopes: str = ""
    idempotency_key: Optional[str] = None

class ApiKeyGenerate(BaseModel):
    provider: str = "API-Sentinel"
    name: str
    description: str = ""
    environment: str = "production"
    expiry_date: Optional[str] = None
    scopes: str = ""
    idempotency_key: Optional[str] = None

class ApiKeyUpdate(BaseModel):
    provider: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    environment: Optional[str] = None
    expiry_date: Optional[str] = None
    scopes: Optional[str] = None

class ApiKeyRotate(BaseModel):
    api_key: Optional[str] = None
    expiry_date: Optional[str] = None

class ScanSecretsRequest(BaseModel): source_dir: str

class SpecRequest(BaseModel):
    spec: Optional[dict[str, Any]] = None
    spec_path: Optional[str] = None
    max_cases_per_endpoint: int = 20

class FuzzRequest(BaseModel):
    target_base_url: str
    test_cases: list[dict[str, Any]]
    allowed_targets: Optional[list[str]] = None
    max_requests: int = 50
    dry_run: bool = False

class ReconcileRequest(BaseModel):
    spec: Optional[dict[str, Any]] = None
    spec_path: Optional[str] = None
    runtime_observations: list[dict[str, Any]]

class DriftRequest(BaseModel):
    old_spec_path: str
    new_spec_path: str
    source_dir: Optional[str] = None
    old_version: str = "v1"
    new_version: str = "v2"

class FullScanRequest(BaseModel):
    spec_path: Optional[str] = None
    old_spec_path: Optional[str] = None
    new_spec_path: Optional[str] = None
    spec_url: Optional[str] = None
    source_dir: Optional[str] = None
    target_base_url: Optional[str] = None
    allowed_targets: Optional[list[str]] = None
    run_runtime_tests: bool = False
    dry_run_runtime: bool = True
    max_runtime_requests: int = 30


def google_settings() -> tuple[str, str, str]:
    client_id = os.getenv("API_SENTINEL_GOOGLE_CLIENT_ID")
    client_secret = os.getenv("API_SENTINEL_GOOGLE_CLIENT_SECRET")
    redirect_uri = os.getenv("API_SENTINEL_GOOGLE_REDIRECT_URI")
    if not client_id or not client_secret or not redirect_uri:
        raise HTTPException(status_code=503, detail="Google sign-in is not configured on this server")
    return client_id, client_secret, redirect_uri

def bearer(authorization: Optional[str]) -> Optional[str]:
    return authorization.removeprefix("Bearer ").strip() if authorization and authorization.startswith("Bearer ") else None

def _client_key(request: Request, action: str) -> str:
    host = request.client.host if request.client else "unknown"
    return f"{action}:{host}"

def _require_session(
    session: Session,
    authorization: Optional[str],
    *,
    reauth: bool = False,
):
    try:
        return vault_service.get_active_session(session, bearer(authorization), require_reauth=reauth)
    except PermissionError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error

def vault_error(error: Exception) -> HTTPException:
    if isinstance(error, ValueError):
        return HTTPException(status_code=400, detail=str(error))
    if isinstance(error, PermissionError):
        return HTTPException(status_code=403, detail=str(error))
    return HTTPException(status_code=404, detail=str(error))

@app.get("/health")
def health() -> dict[str, Any]:
    db_status = database_health()
    return {"status": "ok", "version": APP_VERSION, "database": db_status}

@app.get("/health/ready")
def health_ready() -> JSONResponse:
    db_status = database_health()
    code = 200 if db_status.get("ready") else 503
    return JSONResponse(
        status_code=code,
        content={"ready": bool(db_status.get("ready")), "version": APP_VERSION, "database": db_status},
    )

@app.post("/vault/auth/register", status_code=201)
def vault_register(
    credentials: Credentials,
    request: Request,
    session: Session = Depends(get_db),
) -> dict[str, str]:
    vault_rate_limiter.check(_client_key(request, "register"), limit=10, window_seconds=60)
    try:
        vault_service.register_user(session, credentials.username, credentials.password)
        session.commit()
        return {"status": "registered"}
    except ValueError as error:
        raise vault_error(error)

@app.post("/vault/auth/login")
def vault_login(
    credentials: Credentials,
    request: Request,
    session: Session = Depends(get_db),
) -> dict[str, str]:
    vault_rate_limiter.check(_client_key(request, "login"), limit=15, window_seconds=60)
    try:
        token = vault_service.login_user(session, credentials.username, credentials.password)
        session.commit()
        return {"access_token": token, "token_type": "bearer"}
    except PermissionError as error:
        raise HTTPException(status_code=401, detail="Invalid vault credentials") from error

@app.post("/vault/auth/google/start")
def vault_google_start(
    request: Request,
    session: Session = Depends(get_db),
) -> dict[str, str]:
    vault_rate_limiter.check(_client_key(request, "google_start"), limit=15, window_seconds=60)
    client_id, _, redirect_uri = google_settings()
    state, nonce = vault_service.create_google_state(session, purpose="login")
    session.commit()
    query = urlencode({"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": "openid email profile", "state": state, "nonce": nonce, "prompt": "select_account"})
    return {"authorization_url": f"https://accounts.google.com/o/oauth2/v2/auth?{query}", "state": state}

@app.post("/vault/auth/google/reauth/start")
def vault_google_reauth_start(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, str]:
    vault_rate_limiter.check(_client_key(request, "google_reauth_start"), limit=15, window_seconds=60)
    active = _require_session(session, authorization)
    client_id, _, redirect_uri = google_settings()
    token = bearer(authorization)
    state, nonce = vault_service.create_google_state(
        session,
        purpose="reauth",
        expected_user_id=active.user_id,
        target_session_token=token,
    )
    session.commit()
    query = urlencode({"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": "openid email profile", "state": state, "nonce": nonce, "prompt": "select_account"})
    return {"authorization_url": f"https://accounts.google.com/o/oauth2/v2/auth?{query}", "state": state}

@app.get("/vault/auth/google/callback")
def vault_google_callback(
    state: str,
    code: Optional[str] = None,
    error: Optional[str] = None,
    session: Session = Depends(get_db),
) -> HTMLResponse:
    try:
        client_id, client_secret, redirect_uri = google_settings()
        meta = vault_service.google_state_metadata(session, state)
        nonce = meta["nonce"]
        if error or not code:
            vault_service.fail_google_login(session, state, error or "Google did not return an authorization code")
            session.commit()
            return HTMLResponse("<h1>Google sign-in was cancelled.</h1><p>You may close this tab and return to API-Sentinel.</p>", status_code=400)
        token_response = httpx.post("https://oauth2.googleapis.com/token", data={"code": code, "client_id": client_id, "client_secret": client_secret, "redirect_uri": redirect_uri, "grant_type": "authorization_code"}, timeout=10)
        token_response.raise_for_status()
        claims = id_token.verify_oauth2_token(token_response.json()["id_token"], GoogleRequest(), client_id, clock_skew_in_seconds=10)
        if claims.get("iss") not in {"accounts.google.com", "https://accounts.google.com"} or not claims.get("email_verified") or claims.get("nonce") != nonce:
            raise PermissionError("Google identity verification failed")
        vault_service.complete_google_login(session, state, str(claims["sub"]), str(claims["email"]), str(claims.get("name", "")), str(claims.get("picture", "")))
        session.commit()
        label = "re-verification" if meta["purpose"] == "reauth" else "sign-in"
        return HTMLResponse(f"<h1>Google {label} complete.</h1><p>You may close this tab and return to API-Sentinel.</p>")
    except (httpx.HTTPError, GoogleAuthError, KeyError, ValueError, PermissionError) as exc:
        logging.getLogger("uvicorn.error").warning("Google OAuth callback failed: %s", type(exc).__name__)
        try:
            vault_service.fail_google_login(session, state, "Google verification could not be completed")
            session.commit()
        except Exception:
            session.rollback()
        return HTMLResponse("<h1>Google sign-in failed.</h1><p>Return to API-Sentinel and try again.</p>", status_code=401)

@app.get("/vault/auth/google/poll")
def vault_google_poll(state: str, session: Session = Depends(get_db)) -> dict[str, str]:
    try:
        result = vault_service.google_login_result(session, state)
        session.commit()
        return result
    except PermissionError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error

@app.post("/vault/auth/logout", status_code=204)
def vault_logout(
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> Response:
    vault_service.logout_session(session, bearer(authorization))
    session.commit()
    return Response(status_code=204)

@app.get("/vault/auth/me")
def vault_me(
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    return vault_service.get_profile(session, active.user_id)

@app.post("/vault/auth/reauth")
def vault_reauth(
    credentials: Credentials,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, str]:
    vault_rate_limiter.check(_client_key(request, "reauth"), limit=10, window_seconds=60)
    try:
        vault_service.reauthenticate_local(session, bearer(authorization) or "", credentials.password)
        session.commit()
        return {"status": "reauthenticated"}
    except PermissionError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error

@app.get("/vault/keys")
def vault_keys(
    authorization: Optional[str] = Header(default=None),
    warning_days: int = 30,
    session: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    active = _require_session(session, authorization)
    return vault_service.list_keys(session, active.user_id, warning_days)

@app.get("/vault/summary")
def vault_summary(
    authorization: Optional[str] = Header(default=None),
    warning_days: int = 30,
    session: Session = Depends(get_db),
) -> dict[str, int]:
    active = _require_session(session, authorization)
    counts = Counter(key["status"] for key in vault_service.list_keys(session, active.user_id, warning_days))
    return {
        "active": counts["ACTIVE"],
        "expiring_soon": counts["EXPIRING SOON"],
        "expired": counts["EXPIRED"],
        "no_expiry": counts["NO EXPIRY"],
        "revoked": counts["REVOKED"],
    }

@app.get("/vault/keys/{key_id}")
def vault_get_key(
    key_id: int,
    authorization: Optional[str] = Header(default=None),
    warning_days: int = 30,
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    try:
        return vault_service.get_key_metadata(session, active.user_id, key_id, warning_days)
    except LookupError as error:
        raise vault_error(error)

@app.post("/vault/keys", status_code=201)
def vault_add_key(
    item: ApiKeyCreate,
    authorization: Optional[str] = Header(default=None),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    try:
        created = vault_service.save_key(
            session,
            active.user_id,
            item.model_dump(),
            key_origin="imported",
            idempotency_key=idempotency_key or item.idempotency_key,
            actor_auth_method=active.auth_method,
        )
        session.commit()
        return created
    except ValueError as error:
        raise vault_error(error)

@app.post("/vault/keys/import", status_code=201)
def vault_import_key(
    item: ApiKeyCreate,
    authorization: Optional[str] = Header(default=None),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    try:
        created = vault_service.save_key(
            session,
            active.user_id,
            item.model_dump(),
            key_origin="imported",
            idempotency_key=idempotency_key or item.idempotency_key,
            actor_auth_method=active.auth_method,
        )
        session.commit()
        return created
    except ValueError as error:
        raise vault_error(error)

@app.post("/vault/keys/generate", status_code=201)
def vault_generate_key(
    item: ApiKeyGenerate,
    authorization: Optional[str] = Header(default=None),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    try:
        created = vault_service.generate_internal_key(
            session,
            active.user_id,
            item.model_dump(),
            idempotency_key=idempotency_key or item.idempotency_key,
            actor_auth_method=active.auth_method,
        )
        session.commit()
        return created
    except ValueError as error:
        raise vault_error(error)

@app.patch("/vault/keys/{key_id}")
def vault_update_key(
    key_id: int,
    item: ApiKeyUpdate,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    payload = item.model_dump(exclude_unset=True)
    try:
        updated = vault_service.update_key(
            session,
            active.user_id,
            key_id,
            payload,
            actor_auth_method=active.auth_method,
        )
        session.commit()
        return updated
    except (ValueError, LookupError) as error:
        raise vault_error(error)

@app.post("/vault/keys/{key_id}/revoke")
def vault_revoke_key(
    key_id: int,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    try:
        revoked = vault_service.revoke_key(
            session, active.user_id, key_id, actor_auth_method=active.auth_method
        )
        session.commit()
        return revoked
    except LookupError as error:
        raise vault_error(error)

@app.post("/vault/keys/{key_id}/rotate")
def vault_rotate_key(
    key_id: int,
    item: ApiKeyRotate,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    active = _require_session(session, authorization)
    fields = item.model_dump(exclude_unset=True)
    kwargs: dict[str, Any] = {
        "new_api_key": item.api_key,
        "actor_auth_method": active.auth_method,
    }
    if "expiry_date" in fields:
        kwargs["new_expiry_date"] = fields["expiry_date"]
    try:
        rotated = vault_service.rotate_key(session, active.user_id, key_id, **kwargs)
        session.commit()
        return rotated
    except (ValueError, LookupError) as error:
        raise vault_error(error)

@app.delete("/vault/keys/{key_id}", status_code=204)
def vault_delete_key(
    key_id: int,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> Response:
    active = _require_session(session, authorization)
    try:
        vault_service.delete_key(session, active.user_id, key_id, actor_auth_method=active.auth_method)
        session.commit()
        return Response(status_code=204)
    except LookupError as error:
        raise vault_error(error)

@app.post("/vault/keys/{key_id}/reveal")
def vault_reveal_key(
    key_id: int,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, str]:
    vault_rate_limiter.check(_client_key(request, "reveal"), limit=15, window_seconds=60)
    active = _require_session(session, authorization, reauth=True)
    try:
        secret = vault_service.reveal_key(
            session, active.user_id, key_id, actor_auth_method=active.auth_method
        )
        session.commit()
        return {"api_key": secret}
    except (ValueError, LookupError) as error:
        raise vault_error(error)

@app.get("/vault/audit")
def vault_audit(
    limit: int = 50,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    active = _require_session(session, authorization)
    return vault_service.list_user_audit_events(session, active.user_id, limit)

@app.post("/vault/scan-project")
def vault_scan_project(
    request: ScanSecretsRequest,
    authorization: Optional[str] = Header(default=None),
    session: Session = Depends(get_db),
) -> dict[str, list[dict]]:
    _require_session(session, authorization)
    # Local development retains the existing scanner behaviour. Shared Docker
    # deployments override this to false because a remote client must never
    # choose paths to inspect on the server.
    if os.getenv("API_SENTINEL_ALLOW_PROJECT_SCAN", "true").lower() not in {"1", "true", "yes"}:
        raise HTTPException(status_code=403, detail="Project scanning is disabled on this shared vault server")
    try:
        return {"findings": vault_service.scan_project(request.source_dir)}
    except ValueError as error:
        raise vault_error(error)

@app.get("/history")
def scan_history() -> list[dict]:
    return history()

@app.post("/runtime-compare")
async def runtime_compare(request: RuntimeRequest) -> dict:
    """Run only user-supplied, authorized endpoint comparisons (fails closed on unauthorized hosts)."""
    try:
        return await compare_get(request.old_url, request.new_url, allowed_targets=_server_allowed_targets())
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except httpx.HTTPError as error:
        raise HTTPException(status_code=400, detail=f"Runtime request failed: {error}") from error

@app.post("/scan")
def scan(request: ScanRequest) -> dict:
    try:
        old, new = load_spec(request.old_spec), load_spec(request.new_spec)
        contracts, security = contract_findings(old, new), security_findings(new)
        consumers = source_consumers(request.source_dir, {f["path"] for f in contracts if f["path"]}) if request.source_dir else []
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    findings = contracts + security
    counts = Counter(item["severity"] for item in findings)
    impact = "HIGH" if counts["HIGH"] and consumers else "HIGH" if counts["HIGH"] else "MEDIUM" if counts["MEDIUM"] else "LOW"
    report = {"summary": {"findings": len(findings), "consumers": len(consumers), "impact": impact, "by_severity": dict(counts)}, "findings": findings, "consumers": consumers, "methodology": "HIGH: high finding (especially with a source consumer); MEDIUM: medium finding; LOW: otherwise. Runtime evidence is intentionally not inferred."}
    report["scan_id"] = save(report)
    return report


def resolve_spec(spec: Optional[dict[str, Any]], spec_path: Optional[str]) -> dict[str, Any]:
    if spec and isinstance(spec, dict):
        return spec
    if spec_path:
        return load_spec(spec_path)
    raise HTTPException(status_code=400, detail="Provide 'spec' object or 'spec_path' file path.")


@app.post("/api/discover")
def api_discover(request: SpecRequest) -> dict[str, Any]:
    try:
        spec = resolve_spec(request.spec, request.spec_path)
        return discover_api(spec, source_name=request.spec_path or "provided_spec")
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/analyze-spec")
def api_analyze_spec(request: SpecRequest) -> dict[str, Any]:
    try:
        spec = resolve_spec(request.spec, request.spec_path)
        findings = analyze_specification(spec, source_name=request.spec_path or "")
        counts = Counter(f.get("severity", "LOW") for f in findings)
        return {
            "total_findings": len(findings),
            "by_severity": dict(counts),
            "findings": findings
        }
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/generate-inputs")
def api_generate_inputs(request: SpecRequest) -> dict[str, Any]:
    try:
        spec = resolve_spec(request.spec, request.spec_path)
        endpoints = extract_endpoints(spec, source_spec=request.spec_path or "")
        return generate_all_inputs(endpoints, max_cases_per_endpoint=request.max_cases_per_endpoint)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/dependencies")
def api_dependencies(request: SpecRequest) -> dict[str, Any]:
    try:
        spec = resolve_spec(request.spec, request.spec_path)
        endpoints = extract_endpoints(spec, source_spec=request.spec_path or "")
        edges = detect_dependencies(endpoints)
        return {
            "total_dependencies": len(edges),
            "dependencies": edges
        }
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/sequences")
def api_sequences(request: SpecRequest) -> dict[str, Any]:
    try:
        spec = resolve_spec(request.spec, request.spec_path)
        endpoints = extract_endpoints(spec, source_spec=request.spec_path or "")
        edges = detect_dependencies(endpoints)
        sequences = generate_stateful_sequences(endpoints, edges)
        return {
            "total_sequences": len(sequences),
            "sequences": sequences
        }
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/fuzz")
async def api_fuzz(request: FuzzRequest) -> dict[str, Any]:
    try:
        cancellation_event.clear()
        return await run_fuzzing_suite(
            target_base_url=request.target_base_url,
            test_cases=request.test_cases,
            allowed_targets=request.allowed_targets,
            max_requests=request.max_requests,
            dry_run=request.dry_run,
            cancellation_event=cancellation_event
        )
    except PermissionError as err:
        raise HTTPException(status_code=403, detail=str(err)) from err
    except Exception as err:
        raise HTTPException(status_code=400, detail=f"Fuzzing execution failed: {err}") from err


@app.post("/api/reconcile")
def api_reconcile(request: ReconcileRequest) -> dict[str, Any]:
    try:
        spec = resolve_spec(request.spec, request.spec_path)
        endpoints = extract_endpoints(spec, source_spec=request.spec_path or "")
        mismatches = reconcile_spec_with_runtime(endpoints, request.runtime_observations)
        counts = Counter(m.get("severity", "LOW") for m in mismatches)
        return {
            "total_mismatches": len(mismatches),
            "by_severity": dict(counts),
            "mismatches": mismatches
        }
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/drift")
def api_drift(request: DriftRequest) -> dict[str, Any]:
    try:
        old_spec = load_spec(request.old_spec_path)
        new_spec = load_spec(request.new_spec_path)
        return analyze_version_drift(
            old_spec=old_spec,
            new_spec=new_spec,
            source_dir=request.source_dir or "",
            old_version=request.old_version,
            new_version=request.new_version
        )
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err


@app.post("/api/scan-cancel")
def api_scan_cancel() -> dict[str, str]:
    cancellation_event.set()
    return {"status": "cancellation_requested"}


@app.get("/api/history/filter")
def api_history_filter(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    endpoint: Optional[str] = None,
    limit: int = 20
) -> list[dict[str, Any]]:
    return filter_history(severity=severity, category=category, endpoint=endpoint, limit=limit)


@app.get("/api/scans/{scan_id}")
def api_get_scan(scan_id: int) -> dict[str, Any]:
    report = get_scan(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found")
    return report


def _server_allowed_targets(requested: Optional[list[str]] = None) -> list[str]:
    """Return server-authorized scan targets; never blindly trusts arbitrary URL hostnames."""
    env_allow = [
        item.strip()
        for item in os.getenv("API_SENTINEL_ALLOWED_TARGETS", "").split(",")
        if item.strip()
    ]
    if os.getenv("API_SENTINEL_TRUST_REQUEST_ALLOWLIST", "false").lower() in {"1", "true", "yes"} and requested:
        env_allow.extend(requested)
    return env_allow


def _safe_http_get(url: str, allowed_targets: list[str], *, max_redirects: int = 3) -> httpx.Response:
    """Perform a GET request verifying the target allowlist on the initial URL and every redirect hop."""
    current = url
    for _ in range(max_redirects + 1):
        allowed, reason = is_target_allowed(current, allowed_targets)
        if not allowed:
            raise ValueError(reason)
        resp = httpx.get(current, timeout=8, follow_redirects=False)
        if resp.status_code in {301, 302, 303, 307, 308}:
            location = resp.headers.get("location")
            if not location:
                return resp
            current = urljoin(current, location)
            continue
        return resp
    raise ValueError("Too many redirects while fetching OpenAPI specification")


def _load_spec_from_url(url: str, allowed_targets: Optional[list[str]] = None) -> tuple[dict[str, Any], str, str]:
    """Fetch an OpenAPI spec strictly from an authorized target (no automatic host allowlisting or open redirects)."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid URL: {url}")
    effective_allow = _server_allowed_targets(allowed_targets)
    allowed, reason = is_target_allowed(url, effective_allow)
    if not allowed:
        raise ValueError(reason)

    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidates = [url.strip()]
    for suffix in ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api/openapi.json"):
        candidate = f"{origin}{suffix}"
        if candidate not in candidates:
            candidates.append(candidate)

    for candidate in candidates:
        try:
            resp = _safe_http_get(candidate, effective_allow)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                    return data, candidate, origin
        except ValueError:
            raise
        except Exception:
            continue

    endpoint_path = parsed.path or "/"
    synthesized = {
        "openapi": "3.0.0",
        "info": {"title": f"URL Endpoint Scan ({parsed.netloc})", "version": "1.0.0"},
        "servers": [{"url": origin}],
        "paths": {
            endpoint_path: {
                "get": {
                    "summary": f"Probed endpoint {endpoint_path}",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    return synthesized, url.strip(), origin


@app.post("/api/full-scan")
async def api_full_scan(request: FullScanRequest) -> dict[str, Any]:
    try:
        target_spec_path = request.new_spec_path or request.spec_path
        url_input = request.spec_url or (request.target_base_url if not target_spec_path else None)
        effective_allowed = _server_allowed_targets(request.allowed_targets)
        target_base_url = request.target_base_url

        if target_spec_path:
            main_spec = load_spec(target_spec_path)
            spec_source = str(target_spec_path)
        elif url_input:
            main_spec, spec_source, origin = _load_spec_from_url(url_input, request.allowed_targets)
            if not target_base_url:
                target_base_url = origin
        else:
            raise HTTPException(status_code=400, detail="Must provide 'spec_path', 'new_spec_path', 'spec_url', or 'target_base_url'")

        # 1. API Discovery
        discovery = discover_api(main_spec, source_name=spec_source)
        endpoints = discovery["endpoints"]

        # 2. Comprehensive Spec Analysis
        spec_findings = analyze_specification(main_spec, source_name=spec_source)

        # 3. Contract Drift (if old_spec_path provided)
        drift_data = None
        drift_changes = []
        if request.old_spec_path:
            old_spec = load_spec(request.old_spec_path)
            drift_data = analyze_version_drift(old_spec, main_spec, source_dir=request.source_dir or "")
            drift_changes = drift_data["changes"]

        # 4. Frontend Consumer Impact
        if drift_data is not None:
            consumers = drift_data.get("consumers", [])
        else:
            changed_paths = {ep["path"] for ep in endpoints}
            consumers = source_consumers(request.source_dir, changed_paths) if request.source_dir and changed_paths else []

        # 5. Automated Input Generation
        inputs_data = generate_all_inputs(endpoints)
        test_cases = inputs_data["test_cases"]

        # 6. Operation Dependency Detection
        dependencies = detect_dependencies(endpoints)

        # 7. Stateful Sequence Generation
        sequences = generate_stateful_sequences(endpoints, dependencies)

        # 8. Safe Runtime Testing (Opt-in)
        runtime_results = None
        runtime_mismatches = []
        if request.run_runtime_tests and target_base_url:
            cancellation_event.clear()
            runtime_results = await run_fuzzing_suite(
                target_base_url=target_base_url,
                test_cases=test_cases,
                allowed_targets=effective_allowed or None,
                max_requests=request.max_runtime_requests,
                dry_run=request.dry_run_runtime,
                cancellation_event=cancellation_event
            )
            # 9. Specification vs Runtime Reconciliation
            if runtime_results and runtime_results.get("observations"):
                runtime_mismatches = reconcile_spec_with_runtime(endpoints, runtime_results["observations"])

        # 10. Vulnerability Correlation & Explainable Risk Scoring
        fuzzing_anomalies = runtime_results.get("anomalies", []) if runtime_results else []
        correlated_findings = correlate_all_findings(
            spec_findings=spec_findings,
            drift_changes=drift_changes,
            runtime_mismatches=runtime_mismatches,
            fuzzing_anomalies=fuzzing_anomalies,
            consumers=consumers
        )

        counts = Counter(item["severity"] for item in correlated_findings)
        impact = "HIGH" if counts["HIGH"] else "MEDIUM" if counts["MEDIUM"] else "LOW"

        # Actionable recommendations
        recommendations = []
        for cf in correlated_findings[:8]:
            if cf.get("remediation"):
                recommendations.append({
                    "priority": cf["severity"],
                    "endpoint": f"{cf['method']} {cf['endpoint']}",
                    "action": cf["remediation"]
                })

        report = {
            "summary": {
                "impact": impact,
                "total_findings": len(correlated_findings),
                "by_severity": dict(counts),
                "endpoints_analyzed": len(endpoints),
                "generated_test_cases": len(test_cases),
                "dependencies_found": len(dependencies),
                "sequences_generated": len(sequences),
                "affected_consumers": len(consumers),
                "runtime_anomalies": len(fuzzing_anomalies)
            },
            "api_inventory": endpoints,
            "discovery_statistics": discovery["statistics"],
            "discovery_anomalies": discovery["anomalies"],
            "specification_findings": spec_findings,
            "contract_drift": drift_data,
            "generated_tests": inputs_data,
            "dependencies": dependencies,
            "sequences": sequences,
            "runtime_results": runtime_results,
            "spec_runtime_mismatches": runtime_mismatches,
            "frontend_impact": consumers,
            "correlated_findings": correlated_findings,
            "recommendations": recommendations,
            # Backward-compatibility alias fields
            "findings": correlated_findings
        }

        report["scan_id"] = save(report)
        return report

    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err

