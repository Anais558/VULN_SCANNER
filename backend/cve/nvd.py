import httpx
import re

# Base URL de l'API NVD (National Vulnerability Database — NIST)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Mapping des technos détectées vers des termes de recherche NVD
TECH_KEYWORDS = {
    "apache": "Apache HTTP Server",
    "nginx": "nginx",
    "php": "PHP",
    "mysql": "MySQL",
    "wordpress": "WordPress",
    "drupal": "Drupal",
    "joomla": "Joomla",
    "jquery": "jQuery",
    "bootstrap": "Bootstrap",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
}


def extract_version(value: str) -> str | None:
    """Extrait le numéro de version d'une string comme 'Apache/2.4.25 (Debian)'"""
    match = re.search(r"(\d+\.\d+[\.\d]*)", value)
    return match.group(1) if match else None


def extract_tech_name(value: str) -> str | None:
    """Extrait le nom de la techno depuis la valeur du header"""
    value_lower = value.lower()
    for key, name in TECH_KEYWORDS.items():
        if key in value_lower:
            return name
    return None


def get_severity_from_score(score: float) -> str:
    """Convertit un score CVSS en label de sévérité"""
    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    else:
        return "Low"


async def lookup_cves(tech_name: str, version: str = None) -> list:
    """
    Interroge l'API NVD pour trouver les CVE d'une technologie.
    Retourne une liste de CVE avec leur score CVSS.
    """
    findings = []

    # Construire le terme de recherche
    keyword = tech_name
    if version:
        keyword = f"{tech_name} {version}"

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": 10,  # On prend les 10 plus récentes
    }

    try:
        print(f"[CVE] Recherche NVD pour : {keyword}")

        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(NVD_API_URL, params=params)

        if response.status_code != 200:
            print(f"[CVE] Erreur API NVD : status {response.status_code}")
            return []

        data = response.json()
        vulnerabilities = data.get("vulnerabilities", [])

        print(f"[CVE] {len(vulnerabilities)} CVE trouvées pour {keyword}")

        for item in vulnerabilities:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "Unknown")

            # Récupérer la description en anglais
            descriptions = cve.get("descriptions", [])
            description = next(
                (d["value"] for d in descriptions if d["lang"] == "en"),
                "No description available"
            )

            # Récupérer le score CVSS (v3 en priorité, v2 sinon)
            cvss_score = None
            cvss_version = None
            severity = "Unknown"

            metrics = cve.get("metrics", {})

            if "cvssMetricV31" in metrics:
                cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
                cvss_score = cvss_data.get("baseScore")
                cvss_version = "3.1"
            elif "cvssMetricV30" in metrics:
                cvss_data = metrics["cvssMetricV30"][0]["cvssData"]
                cvss_score = cvss_data.get("baseScore")
                cvss_version = "3.0"
            elif "cvssMetricV2" in metrics:
                cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
                cvss_score = cvss_data.get("baseScore")
                cvss_version = "2.0"

            if cvss_score:
                severity = get_severity_from_score(cvss_score)

            # Date de publication
            published = cve.get("published", "")[:10]  # Format YYYY-MM-DD

            finding = {
                "type": "CVE",
                "severity": severity,
                "cve_id": cve_id,
                "technology": tech_name,
                "version": version or "unknown",
                "cvss_score": cvss_score,
                "cvss_version": cvss_version,
                "published": published,
                "description": description[:300],  # Tronquer pour le JSON
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "remediation": f"Mettre à jour {tech_name} vers la dernière version stable."
            }
            findings.append(finding)

    except httpx.TimeoutException:
        print(f"[CVE] Timeout — API NVD non disponible")
    except Exception as e:
        print(f"[CVE] Erreur : {type(e).__name__} — {e}")

    return findings


async def run_cve_lookup(technologies: list) -> list:
    """
    Lance la recherche CVE pour toutes les technos détectées par le crawler.
    """
    all_findings = []

    for tech in technologies:
        tech_value = tech.get("value", "")
        tech_name = extract_tech_name(tech_value)
        version = extract_version(tech_value)

        if not tech_name:
            print(f"[CVE] Techno non reconnue : {tech_value}")
            continue

        cves = await lookup_cves(tech_name, version)
        all_findings.extend(cves)

    print(f"[CVE] Total : {len(all_findings)} CVE trouvées")
    return all_findings