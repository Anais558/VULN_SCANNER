# Headers de sécurité que tout serveur web devrait envoyer
# Chaque entrée : nom du header, sévérité si absent, description, remédiation

SECURITY_HEADERS = {
    "content-security-policy": {
        "severity": "High",
        "description": "Content Security Policy (CSP) absent. Permet les attaques XSS en autorisant "
                      "l'exécution de scripts depuis n'importe quelle source.",
        "remediation": "Ajouter le header : Content-Security-Policy: default-src 'self'"
    },
    "x-frame-options": {
        "severity": "Medium",
        "description": "X-Frame-Options absent. Le site peut être intégré dans une iframe, "
                      "permettant des attaques de type Clickjacking.",
        "remediation": "Ajouter le header : X-Frame-Options: DENY"
    },
    "x-content-type-options": {
        "severity": "Low",
        "description": "X-Content-Type-Options absent. Le navigateur peut interpréter "
                      "les fichiers différemment du type MIME déclaré (MIME sniffing).",
        "remediation": "Ajouter le header : X-Content-Type-Options: nosniff"
    },
    "strict-transport-security": {
        "severity": "High",
        "description": "HTTP Strict Transport Security (HSTS) absent. Le site est vulnérable "
                      "aux attaques de downgrade HTTPS vers HTTP.",
        "remediation": "Ajouter le header : Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "referrer-policy": {
        "severity": "Low",
        "description": "Referrer-Policy absent. Les URLs visitées peuvent être exposées "
                      "à des tiers via le header Referer.",
        "remediation": "Ajouter le header : Referrer-Policy: strict-origin-when-cross-origin"
    },
    "permissions-policy": {
        "severity": "Low",
        "description": "Permissions-Policy absent. Les fonctionnalités du navigateur "
                      "(caméra, micro, géolocalisation) ne sont pas explicitement restreintes.",
        "remediation": "Ajouter le header : Permissions-Policy: geolocation=(), microphone=(), camera=()"
    },
    "x-xss-protection": {
        "severity": "Low",
        "description": "X-XSS-Protection absent. Les anciens navigateurs n'ont pas "
                      "de protection XSS intégrée activée.",
        "remediation": "Ajouter le header : X-XSS-Protection: 1; mode=block"
    }
}

# Headers qui ne devraient PAS être présents — ils révèlent des infos
LEAKY_HEADERS = {
    "server": {
        "severity": "Low",
        "description": "Le header Server révèle la version du serveur web ({value}). "
                      "Facilite le ciblage par des attaquants.",
        "remediation": "Masquer ou supprimer le header Server dans la config Apache/Nginx."
    },
    "x-powered-by": {
        "severity": "Low",
        "description": "Le header X-Powered-By révèle la technologie utilisée ({value}). "
                      "Facilite les attaques ciblées.",
        "remediation": "Supprimer X-Powered-By : header_remove('X-Powered-By') en PHP."
    },
    "x-aspnet-version": {
        "severity": "Low",
        "description": "Le header X-AspNet-Version révèle la version ASP.NET ({value}).",
        "remediation": "Désactiver dans web.config : <httpRuntime enableVersionHeader='false'/>"
    }
}


class HeadersScanner:
    def __init__(self):
        self.findings = []

    def scan_page(self, page: dict) -> list:
        """Analyse les headers d'une page"""
        findings = []
        url = page["url"]
        headers = {k.lower(): v for k, v in page["headers"].items()}

        # Vérifier les headers de sécurité manquants
        for header_name, config in SECURITY_HEADERS.items():
            if header_name not in headers:
                findings.append({
                    "type": "Missing Security Header",
                    "severity": config["severity"],
                    "url": url,
                    "parameter": header_name,
                    "payload": "N/A",
                    "evidence": f"Header '{header_name}' absent de la réponse HTTP",
                    "description": config["description"],
                    "remediation": config["remediation"]
                })

        # Vérifier les headers qui leak des infos
        for header_name, config in LEAKY_HEADERS.items():
            if header_name in headers:
                value = headers[header_name]
                findings.append({
                    "type": "Information Disclosure",
                    "severity": config["severity"],
                    "url": url,
                    "parameter": header_name,
                    "payload": "N/A",
                    "evidence": f"Header '{header_name}: {value}' présent",
                    "description": config["description"].replace("{value}", value),
                    "remediation": config["remediation"]
                })

        return findings

    def run(self, crawl_results: dict) -> list:
        """Lance l'analyse des headers sur toutes les pages"""
        pages = crawl_results.get("pages", [])
        print(f"[HEADERS] Début du scan — {len(pages)} pages")

        # On analyse seulement la première page pour éviter les doublons
        # Tous les headers sont identiques sur un même serveur
        if pages:
            findings = self.scan_page(pages[0])
            self.findings.extend(findings)

        print(f"[HEADERS] Terminé — {len(self.findings)} problèmes trouvés")
        return self.findings