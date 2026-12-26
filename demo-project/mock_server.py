"""Controlled Local Mock API Server for API-Sentinel Testing.

Provides deterministic responses for demo-project routes, including deliberate
security weaknesses (unauthenticated admin endpoint, validation bypass, status code divergence)
strictly on localhost for safe local experimentation.
"""
from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="API-Sentinel Demo Mock Server")

class CreateUserPayload(BaseModel):
    name: str
    email: Optional[str] = None
    role: Optional[str] = "user"
    isAdmin: Optional[bool] = False

@app.get("/users")
def get_users(page: Optional[int] = None):
    # If page is missing or invalid, demonstrate validation
    return [{"id": "1", "password": "mutated_password_leak_demo", "name": "Alice"}]

@app.post("/users", status_code=201)
def create_user(payload: dict):
    # Demonstrates mass assignment: echoes back injected isAdmin
    return {"id": "102", "name": payload.get("name", "New User"), "role": payload.get("role", "user"), "isAdmin": payload.get("isAdmin", False)}

@app.get("/users/{id}")
def get_user_by_id(id: str):
    return {"id": id, "name": "Alice"}

@app.post("/auth/login")
def login(creds: dict):
    return {"token": "mock-jwt-token-abcdef123456"}

@app.get("/profile")
def profile(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return {"username": "alice", "role": "developer"}

@app.get("/admin/config")
def admin_config():
    # Intentionally vulnerable unauthenticated admin route
    return {"api_key": "mock_secret_key_12345", "environment": "demo-local"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8001)
