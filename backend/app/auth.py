import time
import jwt
from fastapi import Depends, HTTPException, Request
from .config import Env

ROLES = {"viewer": 1, "analyst": 2, "admin": 3}
_ALGO = "HS256"
_secret = Env.secret


def set_secret(s: str):
    global _secret
    _secret = s


def make_token(username: str, role: str, hours: int = 8) -> str:
    return jwt.encode({"sub": username, "role": role, "exp": int(time.time()) + hours * 3600}, _secret, algorithm=_ALGO)


def decode(token: str) -> dict:
    try:
        return jwt.decode(token, _secret, algorithms=[_ALGO])
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token")


def current_user(request: Request) -> dict:
    h = request.headers.get("authorization", "")
    tok = h[7:] if h.lower().startswith("bearer ") else request.query_params.get("token", "")
    if not tok:
        raise HTTPException(401, "Not authenticated")
    d = decode(tok)
    return {"username": d["sub"], "role": d["role"]}


def require(role: str):
    need = ROLES[role]

    def dep(u: dict = Depends(current_user)):
        if ROLES.get(u["role"], 0) < need:
            raise HTTPException(403, f"Requires {role} role")
        return u
    return dep


class LoginLimiter:
    """5 failed logins per minute per client address."""
    def __init__(self):
        self.f: dict[str, list[float]] = {}

    def check(self, ip: str):
        now = time.time()
        L = [t for t in self.f.get(ip, []) if now - t < 60]
        self.f[ip] = L
        if len(L) >= 5:
            raise HTTPException(429, "Too many failed logins. Try again in a minute.")

    def fail(self, ip: str):
        self.f.setdefault(ip, []).append(time.time())
