import httpx
from bs4 import BeautifulSoup

# Payloads XSS classiques — du plus simple au plus contourné
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg onload=alert('XSS')>",
    "'\"><script>alert('XSS')</script>",
    "<body onload=alert('XSS')>",
]

class XSSScanner:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client
        self.findings = []

    async def scan_form(self, form: dict) -> list:
        """Teste un formulaire pour les vulnérabilités XSS"""
        findings = []
        action = form["action"]
        method = form["method"]

        # On teste chaque champ du formulaire
        for input_field in form["inputs"]:
            field_name = input_field["name"]

            # Ignorer les champs sans nom ou les champs cachés système
            if not field_name or field_name in ["user_token", "submit", "Login"]:
                continue

            for payload in XSS_PAYLOADS:
                # Construire les données du formulaire avec le payload
                form_data = {}
                for f in form["inputs"]:
                    if f["name"] == field_name:
                        form_data[f["name"]] = payload  # On injecte ici
                    elif f["name"]:
                        form_data[f["name"]] = f["value"] or "test"

                try:
                    # Envoyer la requête
                    if method == "POST":
                        response = await self.client.post(action, data=form_data)
                    else:
                        response = await self.client.get(action, params=form_data)

                    # Vérifier si le payload est reflété dans la réponse
                    if payload in response.text:
                        finding = {
                            "type": "XSS",
                            "severity": "High",
                            "url": action,
                            "parameter": field_name,
                            "payload": payload,
                            "evidence": f"Payload reflété dans la réponse HTTP",
                            "description": f"Le paramètre '{field_name}' est vulnérable au Cross-Site Scripting. "
                                         f"Un attaquant peut injecter du code JavaScript malveillant.",
                            "remediation": "Échapper les données utilisateur avec htmlspecialchars() "
                                          "et implémenter une Content Security Policy (CSP)."
                        }
                        findings.append(finding)
                        print(f"[XSS] Vulnérabilité trouvée sur {action} — paramètre: {field_name}")
                        # On a trouvé une vuln sur ce champ, on passe au suivant
                        break

                except Exception as e:
                    print(f"[XSS] Erreur sur {action} : {type(e).__name__} — {e}")
                    continue

        return findings

    async def scan_url_params(self, input_data: dict) -> list:
        """Teste les paramètres GET dans les URLs"""
        findings = []
        url = input_data["url"]
        params = input_data["params"]

        for param_name, param_value in params.items():
            for payload in XSS_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = payload

                try:
                    response = await self.client.get(url.split("?")[0], params=test_params)

                    if payload in response.text:
                        finding = {
                            "type": "XSS",
                            "severity": "High",
                            "url": url,
                            "parameter": param_name,
                            "payload": payload,
                            "evidence": f"Payload reflété dans la réponse HTTP",
                            "description": f"Le paramètre GET '{param_name}' est vulnérable au XSS.",
                            "remediation": "Échapper les données utilisateur avec htmlspecialchars() "
                                          "et implémenter une Content Security Policy (CSP)."
                        }
                        findings.append(finding)
                        print(f"[XSS] Vulnérabilité trouvée — paramètre GET: {param_name}")
                        break

                except Exception as e:
                    print(f"[XSS] Erreur : {type(e).__name__} — {e}")
                    continue

        return findings

    async def run(self, crawl_results: dict) -> list:
        """Lance le scan XSS sur tous les formulaires et paramètres trouvés"""
        print(f"[XSS] Début du scan — {len(crawl_results['forms'])} formulaires, "
              f"{len(crawl_results['inputs'])} paramètres GET")

        # Scanner les formulaires
        for form in crawl_results["forms"]:
            findings = await self.scan_form(form)
            self.findings.extend(findings)

        # Scanner les paramètres GET
        for input_data in crawl_results["inputs"]:
            findings = await self.scan_url_params(input_data)
            self.findings.extend(findings)

        print(f"[XSS] Terminé — {len(self.findings)} vulnérabilités trouvées")
        return self.findings