
import os
import re
import tempfile

from fastapi import (
    FastAPI,
    UploadFile,
    File,
    HTTPException,
    Depends,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from backend.services.packet_analyzer import analyze_pcap
from backend.services.live_capture import (
    start_capture,
    stop_capture,
    get_live_stats,
)
from backend.services.auth import (
    register_user,
    login_user,
    get_user_from_token,
    logout_user,
)

app = FastAPI(
    title="NETSCOPE - Network Traffic Analyzer",
    description="Network traffic analysis and monitoring API",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer(auto_error=False)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)


def require_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
        )

    user = get_user_from_token(credentials.credentials)

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session.",
        )

    return user


@app.get("/")
def root():
    return {
        "message": "NETSCOPE API is running",
        "version": "2.0.0",
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "NETSCOPE",
    }


@app.post("/api/auth/register")
def register(request: RegisterRequest):
    if not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        request.email.strip(),
    ):
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid email address.",
        )

    try:
        user = register_user(
            request.username,
            request.email,
            request.password,
        )
        return {
            "status": "success",
            "message": "Account created successfully.",
            "user": user,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/auth/login")
def login(request: LoginRequest):
    try:
        return login_user(
            request.identifier,
            request.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc))


@app.get("/api/auth/me")
def current_user(user=Depends(require_user)):
    return {
        "status": "success",
        "user": user,
    }


@app.post("/api/auth/logout")
def logout(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    user=Depends(require_user),
):
    logout_user(credentials.credentials)
    return {
        "status": "success",
        "message": "Logged out successfully.",
    }


@app.get("/api/stats")
def network_stats(user=Depends(require_user)):
    stats = get_live_stats()
    return stats


@app.post("/api/analyze/pcap")
async def upload_pcap(
    file: UploadFile = File(...),
    user=Depends(require_user),
):
    filename = (file.filename or "").lower()

    if not filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(
            status_code=400,
            detail="Only PCAP and PCAPNG files are supported.",
        )

    temp_path = None

    try:
        content = await file.read(25 * 1024 * 1024 + 1)

        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="Maximum upload size is 25 MB.",
            )

        if not content:
            raise HTTPException(
                status_code=400,
                detail="Uploaded file is empty.",
            )

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".pcap",
        ) as temp:
            temp.write(content)
            temp_path = temp.name

        result = analyze_pcap(temp_path)

        return {
            "status": "success",
            "filename": file.filename,
            "analysis": result,
        }

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Unable to analyze this capture file.",
        )
    finally:
        await file.close()

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


@app.post("/api/live/start")
def live_start(user=Depends(require_user)):
    try:
        return start_capture()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/api/live/stop")
def live_stop(user=Depends(require_user)):
    try:
        return stop_capture()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.get("/api/live/stats")
def live_stats(user=Depends(require_user)):
    return get_live_stats()
