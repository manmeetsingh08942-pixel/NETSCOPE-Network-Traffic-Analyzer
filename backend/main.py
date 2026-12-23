
import os
import tempfile

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.services.packet_analyzer import analyze_pcap
from backend.services.live_capture import (
    start_capture,
    stop_capture,
    get_live_stats,
)

app = FastAPI(
    title="Network Traffic Analyzer",
    description="Network traffic analysis and monitoring API",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "message": "Network Traffic Analyzer API is running",
        "version": "1.0.0"
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "Network Traffic Analyzer"
    }


@app.get("/api/stats")
def network_stats():
    return {
        "total_packets": 0,
        "total_bytes": 0,
        "active_connections": 0,
        "protocols": {
            "TCP": 0,
            "UDP": 0,
            "DNS": 0,
            "HTTP": 0
        }
    }


@app.post("/api/analyze/pcap")
async def upload_pcap(file: UploadFile = File(...)):
    filename = (file.filename or "").lower()

    if not filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(
            status_code=400,
            detail="Only PCAP and PCAPNG files are supported."
        )

    temp_path = None

    try:
        content = await file.read(25 * 1024 * 1024 + 1)

        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="Maximum upload size is 25 MB."
            )

        if not content:
            raise HTTPException(
                status_code=400,
                detail="Uploaded file is empty."
            )

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".pcap"
        ) as temp:
            temp.write(content)
            temp_path = temp.name

        result = analyze_pcap(temp_path)

        return {
            "status": "success",
            "filename": file.filename,
            "analysis": result
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Unable to analyze this capture file."
        )

    finally:
        await file.close()

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


@app.post("/api/live/start")
def live_start():
    try:
        return start_capture()
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc)
        )


@app.post("/api/live/stop")
def live_stop():
    try:
        return stop_capture()
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc)
        )


@app.get("/api/live/stats")
def live_stats():
    return get_live_stats()
