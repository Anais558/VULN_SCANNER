import httpx
import re

# Payloads SQLi — détection par erreur et par comportement
SQLI_PAYLOADS = [
    "'",                          # Quote simple — provoque une erreur SQL
    "''",                         # Double quote
    "' OR '1'='1",               # Bypass classique
    "' OR '1'='1' --",           # Avec commentaire
    "' OR 1=1 --",               # Variante numérique
    "\" OR \"1\"=\"1",           # Avec guillemets doubles
    "1' ORDER BY 1--",           # Détection du nombre de colonnes
    "1' ORDER BY 2--",
    "1' ORDER BY 3--",
]

# Messages d'erreur SQL qui trahissent une vulnérabilité
SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "mysql_query",
    "pg_query",
    "sqlite_",
    "ora-01756",
    "odbc driver",
    "microsoft ole db provider for sql server",
    "division by zero",
    "supplied argument is not a valid mysql",
]

class SQLiScanner:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client
        self.findings = []

    def detect_sql_error(self, response_text: str) -> str | None:
        """Cherche des messages d'erreur SQL dans la réponse"""
        text_lower = response_text.lower()
        for error in SQL_ERRORS:
            if error in text_lower:
                return error
        return None

    async def get_baseline(self, url: str, method: str, 
                           form_data: dict) -> str:
        """Récupère la réponse normale sans payload pour comparaison"""
        try:
            if method == "POST":
                response = await self.client.post(url, data=form_data)
            else:
                response = await self.client.get(url, params=form_data)
            return response.text
        except:
            return ""

    async def scan_form(self, form: dict) -> list:
        """Teste un formulaire pour les vulnérabilités SQLi"""
        findings = []
        action = form["action"]
        method = form["method"]

        for input_field in form["inputs"]:
            field_name = input_field["name"]

            if not field_name or field_name in ["user_token", "submit", 
                                                 "Login", "Upload"]:
                continue

            # Récupérer la baseline (réponse normale)
            baseline_data = {}
            for f in form["inputs"]:
                if f["name"]:
                    baseline_data[f["name"]] = f["value"] or "test"
            baseline = await self.get_baseline(action, method, baseline_data)

            for payload in SQLI_PAYLOADS:
                form_data = {}
                for f in form["inputs"]:
                    if f["name"] == field_name:
                        form_data[f["name"]] = payload
                    elif f["name"]:
                        form_data[f["name"]] = f["value"] or "test"

                try:
                    if method == "POST":
                        response = await self.client.post(action, data=form_data)
                    else:
                        response = await self.client.get(action, params=form_data)

                    # Méthode 1 — détection par erreur SQL
                    sql_error = self.detect_sql_error(response.text)
                    if sql_error:
                        finding = {
                            "type": "SQLi",
                            "severity": "Critical",
                            "url": action,
                            "parameter": field_name,
                            "payload": payload,
                            "evidence": f"Erreur SQL détectée : '{sql_error}'",
                            "description": f"Le paramètre '{field_name}' est vulnérable à l'injection SQL. "
                                          f"Un attaquant peut lire, modifier ou supprimer des données en base.",
                            "remediation": "Utiliser des requêtes préparées (prepared statements) "
                                          "et des ORM. Ne jamais concaténer des entrées utilisateur dans une requête SQL."
                        }
                        findings.append(finding)
                        print(f"[SQLi] Vulnérabilité trouvée (erreur SQL) sur {action} — paramètre: {field_name}")
                        break

                    # Méthode 2 — détection par différence de réponse
                    if baseline and len(response.text) != len(baseline):
                        diff = abs(len(response.text) - len(baseline))
                        # Une différence significative peut indiquer une injection
                        if diff > 50:
                            finding = {
                                "type": "SQLi",
                                "severity": "Critical",
                                "url": action,
                                "parameter": field_name,
                                "payload": payload,
                                "evidence": f"Différence de réponse détectée ({diff} caractères)",
                                "description": f"Le paramètre '{field_name}' produit des réponses anormales "
                                              f"lors d'injections SQL — possible vulnérabilité blind SQLi.",
                                "remediation": "Utiliser des requêtes préparées (prepared statements) "
                                              "et des ORM. Ne jamais concaténer des entrées utilisateur."
                            }
                            findings.append(finding)
                            print(f"[SQLi] Possible blind SQLi sur {action} — paramètre: {field_name}")
                            break

                except Exception as e:
                    print(f"[SQLi] Erreur sur {action} : {type(e).__name__} — {e}")
                    continue

        return findings

    async def scan_url_params(self, input_data: dict) -> list:
        """Teste les paramètres GET pour SQLi"""
        findings = []
        url = input_data["url"]
        params = input_data["params"]
        base_url = url.split("?")[0]

        for param_name in params:
            baseline_params = dict(params)
            baseline = await self.get_baseline(base_url, "GET", baseline_params)

            for payload in SQLI_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = payload

                try:
                    response = await self.client.get(base_url, params=test_params)

                    sql_error = self.detect_sql_error(response.text)
                    if sql_error:
                        finding = {
                            "type": "SQLi",
                            "severity": "Critical",
                            "url": url,
                            "parameter": param_name,
                            "payload": payload,
                            "evidence": f"Erreur SQL détectée : '{sql_error}'",
                            "description": f"Le paramètre GET '{param_name}' est vulnérable à l'injection SQL.",
                            "remediation": "Utiliser des requêtes préparées et des ORM."
                        }
                        findings.append(finding)
                        print(f"[SQLi] Vulnérabilité trouvée (GET) — paramètre: {param_name}")
                        break

                except Exception as e:
                    print(f"[SQLi] Erreur : {type(e).__name__} — {e}")
                    continue

        return findings

    async def run(self, crawl_results: dict) -> list:
        """Lance le scan SQLi sur tous les formulaires et paramètres"""
        print(f"[SQLi] Début du scan — {len(crawl_results['forms'])} formulaires")

        for form in crawl_results["forms"]:
            findings = await self.scan_form(form)
            self.findings.extend(findings)

        for input_data in crawl_results["inputs"]:
            findings = await self.scan_url_params(input_data)
            self.findings.extend(findings)

        print(f"[SQLi] Terminé — {len(self.findings)} vulnérabilités trouvées")
        return self.findings