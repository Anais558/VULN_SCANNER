import os
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML


def calculate_global_risk(findings: list) -> str:
    """Calcule le risque global basé sur les findings"""
    severities = [f.get("severity", "") for f in findings]
    if "Critical" in severities:
        return "Critical"
    elif "High" in severities:
        return "High"
    elif "Medium" in severities:
        return "Medium"
    return "Low"


def count_by_severity(findings: list) -> dict:
    """Compte les findings par sévérité"""
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        sev = f.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1
    return counts


def generate_pdf_report(
    target: str,
    pages_found: int,
    forms_found: int,
    technologies: list,
    findings: list,
    output_path: str = "report.pdf"
) -> str:
    """Génère un rapport PDF professionnel depuis les findings du scanner"""

    # Séparer CVE des autres findings
    cve_findings = [f for f in findings if f.get("type") == "CVE"]
    vuln_findings = [f for f in findings if f.get("type") != "CVE"]

    # Trier par sévérité
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    vuln_findings.sort(key=lambda x: severity_order.get(x.get("severity", "Low"), 4))
    cve_findings.sort(key=lambda x: -(x.get("cvss_score") or 0))

    # Préparer les données pour le template
    context = {
        "target": target,
        "scan_date": datetime.now().strftime("%d/%m/%Y à %H:%M"),
        "pages_found": pages_found,
        "forms_found": forms_found,
        "total_findings": len(findings),
        "technologies": technologies,
        "vuln_findings": vuln_findings,
        "cve_findings": cve_findings,
        "global_risk": calculate_global_risk(findings),
        "counts": count_by_severity(findings),
    }

    # Charger et rendre le template Jinja2
    template_dir = os.path.join(os.path.dirname(__file__))
    env = Environment(loader=FileSystemLoader(template_dir))
    template = env.get_template("template.html")
    html_content = template.render(**context)

    # Générer le PDF avec WeasyPrint
    print(f"[REPORT] Génération du PDF : {output_path}")
    HTML(string=html_content).write_pdf(output_path)
    print(f"[REPORT] PDF généré avec succès : {output_path}")

    return output_path