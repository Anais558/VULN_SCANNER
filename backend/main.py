import os
import tempfile
from typing import Optional
from datetime import datetime
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from backend.crawler.crawler import Crawler
from backend.scanner.xss import XSSScanner
from backend.scanner.sqli import SQLiScanner
from backend.scanner.headers import HeadersScanner
from backend.cve.nvd import run_cve_lookup
from backend.report.generator import generate_pdf_report

app = FastAPI(
    title="VulnScanner",
    description="Web Application Vulnerability Scanner",
    version="0.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Cache du dernier scan
last_scan_result = {}

# Cibles autorisées — sites de test volontairement vulnérables uniquement
ALLOWED_TARGETS = [
    "testphp.vulnweb.com",
    "demo.testfire.net",
    "zero.webappsecurity.com",
    "localhost",
    "127.0.0.1",
]

def is_target_allowed(target: str) -> bool:
    host = urlparse(target).netloc.split(":")[0]
    return host in ALLOWED_TARGETS

class ScanRequest(BaseModel):
    target: str
    modules: list[str] = ["xss", "sqli", "headers"]
    auth: Optional[dict] = None
    allow_manual: bool = False

class ScanResponse(BaseModel):
    target: str
    status: str
    pages_found: int = 0
    forms_found: int = 0
    technologies: list = []
    findings: list = []

@app.get("/")
def health():
    return {"status": "ok", "version": "0.1.0"}

@app.get("/allowed-targets")
def get_allowed_targets():
    """Liste des cibles autorisées, utilisée par le frontend pour le select"""
    return {"targets": ALLOWED_TARGETS}

@app.post("/scan", response_model=ScanResponse)
async def launch_scan(request: ScanRequest):
    global last_scan_result

    if not request.allow_manual and not is_target_allowed(request.target):
        return ScanResponse(target=request.target, status="target_not_allowed")

    async with httpx.AsyncClient(
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        follow_redirects=True,
        timeout=10.0,
        verify=False
    ) as client:

        crawler = Crawler(target=request.target, max_pages=20, auth=request.auth)

        if request.auth:
            success = await crawler.authenticate(client)
            if not success:
                return ScanResponse(target=request.target, status="auth_failed")

        crawl_results = await crawler.crawl_with_client(client)
        findings = []

        if "xss" in request.modules:
            xss_scanner = XSSScanner(client=client)
            findings.extend(await xss_scanner.run(crawl_results))

        if "sqli" in request.modules:
            sqli_scanner = SQLiScanner(client=client)
            findings.extend(await sqli_scanner.run(crawl_results))

        if "headers" in request.modules:
            headers_scanner = HeadersScanner()
            findings.extend(headers_scanner.run(crawl_results))

        cve_findings = await run_cve_lookup(crawl_results["technologies"])
        findings.extend(cve_findings)

    # Sauvegarder dans le cache
    last_scan_result = {
        "target": request.target,
        "pages_found": len(crawl_results["pages"]),
        "forms_found": len(crawl_results["forms"]),
        "technologies": crawl_results["technologies"],
        "findings": findings
    }

    return ScanResponse(
        target=request.target,
        status="completed",
        pages_found=len(crawl_results["pages"]),
        forms_found=len(crawl_results["forms"]),
        technologies=crawl_results["technologies"],
        findings=findings
    )

@app.post("/report")
async def generate_report():
    global last_scan_result

    if not last_scan_result:
        return {"error": "Aucun scan disponible — lancez d'abord un scan"}

    output_path = os.path.join(
        tempfile.gettempdir(),
        f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )

    generate_pdf_report(
        target=last_scan_result["target"],
        pages_found=last_scan_result["pages_found"],
        forms_found=last_scan_result["forms_found"],
        technologies=last_scan_result["technologies"],
        findings=last_scan_result["findings"],
        output_path=output_path
    )

    if not os.path.exists(output_path):
        return {"error": "PDF generation failed"}

    return FileResponse(
        path=output_path,
        filename=f"vulnscan_report_{datetime.now().strftime('%Y%m%d')}.pdf",
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=vulnscan_report.pdf"}
    )