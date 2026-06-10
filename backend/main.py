import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from backend.crawler.crawler import Crawler
from backend.scanner.xss import XSSScanner
from backend.scanner.sqli import SQLiScanner
from backend.scanner.headers import HeadersScanner
from backend.cve.nvd import run_cve_lookup
from fastapi.responses import FileResponse
from backend.report.generator import generate_pdf_report
from datetime import datetime
import os

app = FastAPI(
    title="VulnScanner",
    description="Web Application Vulnerability Scanner",
    version="0.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    target: str
    modules: list[str] = ["xss", "sqli", "headers"]
    auth: dict = None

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

@app.post("/scan", response_model=ScanResponse)
async def launch_scan(request: ScanRequest):

    async with httpx.AsyncClient(
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        },
        follow_redirects=True,
        timeout=10.0,
        verify=False
    ) as client:

        # Étape 1 — Authentification avec le client partagé
        crawler = Crawler(
            target=request.target,
            max_pages=20,
            auth=request.auth
        )

        if request.auth:
            success = await crawler.authenticate(client)
            if not success:
                return ScanResponse(
                    target=request.target,
                    status="auth_failed",
                )

        # Étape 2 — Crawler avec le même client (cookies préservés)
        crawl_results = await crawler.crawl_with_client(client)

        findings = []

        # Étape 3 — XSS
        if "xss" in request.modules:
            xss_scanner = XSSScanner(client=client)
            findings.extend(await xss_scanner.run(crawl_results))

        # Étape 4 — SQLi
        if "sqli" in request.modules:
            sqli_scanner = SQLiScanner(client=client)
            findings.extend(await sqli_scanner.run(crawl_results))
        
        # Étape 5 — Headers
        if "headers" in request.modules:
            headers_scanner = HeadersScanner()
            findings.extend(headers_scanner.run(crawl_results))

        # Étape 6 — CVE Lookup
        cve_findings = await run_cve_lookup(crawl_results["technologies"])
        findings.extend(cve_findings)

    return ScanResponse(
        target=request.target,
        status="completed",
        pages_found=len(crawl_results["pages"]),
        forms_found=len(crawl_results["forms"]),
        technologies=crawl_results["technologies"],
        findings=findings
    )

@app.post("/report")
async def generate_report(request: ScanRequest):
    """Lance un scan complet et génère un rapport PDF"""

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
                return {"error": "Authentication failed"}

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

    # CVE lookup
    cve_findings = await run_cve_lookup(crawl_results["technologies"])
    findings.extend(cve_findings)

    # Générer le PDF
    output_path = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    generate_pdf_report(
        target=request.target,
        pages_found=len(crawl_results["pages"]),
        forms_found=len(crawl_results["forms"]),
        technologies=crawl_results["technologies"],
        findings=findings,
        output_path=output_path
    )

    return FileResponse(
        path=output_path,
        filename=f"vulnscan_report_{datetime.now().strftime('%Y%m%d')}.pdf",
        media_type="application/pdf"
    )