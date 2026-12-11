#!/usr/bin/env python3
"""Run the built Vercel project locally the way Vercel serves it: static files + /api/* handled by api/index.py, with the
headers from vercel.json applied. For testing before you deploy:   python deploy/vercel_local.py vercel 8130"""
import fnmatch, importlib.util, json, re, sys
from pathlib import Path
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

site = Path(sys.argv[1] if len(sys.argv) > 1 else "vercel").resolve()
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8130
sys.path.insert(0, str(site))
spec = importlib.util.spec_from_file_location("fn", site / "api" / "index.py"); fn = importlib.util.module_from_spec(spec); spec.loader.exec_module(fn)
cfg = json.loads((site / "vercel.json").read_text())
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.router.routes.extend(fn.app.router.routes)                         # the rewrite /api/(.*) -> /api/index
app.get("/")(lambda: FileResponse(site / "index.html"))
app.mount("/", StaticFiles(directory=site), name="static")


@app.middleware("http")
async def vercel_headers(request: Request, call_next):
    resp = await call_next(request)
    for rule in cfg.get("headers", []):
        if re.fullmatch(rule["source"].replace("(.*)", ".*"), request.url.path):
            for h in rule["headers"]:
                resp.headers[h["key"]] = h["value"]
    return resp

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
