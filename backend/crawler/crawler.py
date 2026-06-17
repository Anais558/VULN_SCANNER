import asyncio
from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup


class Crawler:
    def __init__(self, target: str, max_pages: int = 20, auth: dict = None):
        self.target = target
        self.max_pages = max_pages
        self.auth = auth
        self.visited = set()
        self.to_visit = [target]
        self.results = {
            "pages": [],
            "forms": [],
            "inputs": [],
            "technologies": []
        }

    def is_same_domain(self, url: str) -> bool:
        base = urlparse(self.target).netloc
        target = urlparse(url).netloc
        return base == target

    def extract_links(self, html: str, current_url: str) -> list:
        soup = BeautifulSoup(html, "html.parser")
        links = []
        for tag in soup.find_all("a", href=True):
            href = tag["href"]
            if href.startswith("javascript") or href == "#":
                continue
            full_url = urljoin(current_url, href)
            if self.is_same_domain(full_url):
                links.append(full_url)
        return links

    def extract_forms(self, html: str, current_url: str) -> list:
        soup = BeautifulSoup(html, "html.parser")
        forms = []
        for form in soup.find_all("form"):
            form_data = {
                "page": current_url,
                "action": urljoin(current_url, form.get("action", "")),
                "method": form.get("method", "get").upper(),
                "inputs": []
            }
            for input_tag in form.find_all(["input", "textarea", "select"]):
                form_data["inputs"].append({
                    "name": input_tag.get("name", ""),
                    "type": input_tag.get("type", "text"),
                    "value": input_tag.get("value", "")
                })
            forms.append(form_data)
        return forms

    def extract_get_params(self, url: str) -> dict:
        parsed = urlparse(url)
        params = {}
        if parsed.query:
            for param in parsed.query.split("&"):
                if "=" in param:
                    key, value = param.split("=", 1)
                    params[key] = value
        return params

    def detect_technologies(self, headers: dict, html: str) -> list:
        techs = []
        server = headers.get("server", "")
        if server:
            techs.append({"type": "server", "value": server})
        powered_by = headers.get("x-powered-by", "")
        if powered_by:
            techs.append({"type": "framework", "value": powered_by})
        soup = BeautifulSoup(html, "html.parser")
        meta_gen = soup.find("meta", {"name": "generator"})
        if meta_gen:
            gen = meta_gen.get("content", "")
            if gen:
                techs.append({"type": "cms", "value": gen})
        for script in soup.find_all("script", src=True):
            src = script["src"].lower()
            if "jquery" in src:
                techs.append({"type": "library", "value": "jQuery"})
            if "bootstrap" in src:
                techs.append({"type": "library", "value": "Bootstrap"})
        return techs

    async def authenticate(self, client: httpx.AsyncClient) -> bool:
        """Se connecte et récupère les cookies de session"""
        if not self.auth:
            return True

        login_url = self.auth.get("login_url")
        username = self.auth.get("username")
        password = self.auth.get("password")

        try:
            # Vider les cookies existants pour repartir sur une session propre
            client.cookies.clear()

            # Étape 1 — GET pour récupérer un token CSRF frais
            print(f"[AUTH] Récupération du token CSRF depuis {login_url}")
            response = await client.get(login_url)

            soup = BeautifulSoup(response.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            user_token = token_input["value"] if token_input else ""
            print(f"[AUTH] Token CSRF récupéré : {user_token[:10]}...")

            # Étape 2 — POST avec credentials + token
            login_data = {
                "username": username,
                "password": password,
                "Login": "Login",
                "user_token": user_token
            }

            response = await client.post(
                login_url,
                data=login_data,
                follow_redirects=False,
                cookies=client.cookies
            )

            print(f"[AUTH] Status POST : {response.status_code}")
            print(f"[AUTH] Location : {response.headers.get('location', 'aucun')}")

            # 302 vers index.php = succès
            if response.status_code == 302:
                location = response.headers.get("location", "")
                if "index.php" in location:
                    base = login_url.rsplit("/login.php", 1)[0]
                    await client.get(f"{base}/index.php", follow_redirects=True)
                    print("[AUTH] Authentification réussie")
                    return True

            print("[AUTH] Authentification échouée")
            return False

        except Exception as e:
            print(f"[AUTH] Erreur : {type(e).__name__} — {e}")
            return False

    async def crawl_with_client(self, client: httpx.AsyncClient) -> dict:
        """Crawl en utilisant un client httpx existant (session partagée)"""
        # Réinitialisation de l'état à chaque scan
        self.visited = set()
        self.to_visit = [self.target]
        self.results = {
            "pages": [],
            "forms": [],
            "inputs": [],
            "technologies": []
        }
        
        while self.to_visit and len(self.visited) < self.max_pages:
            url = self.to_visit.pop(0)

            if url in self.visited:
                continue

            try:
                print(f"[CRAWL] Visite : {url}")
                response = await client.get(url)
                self.visited.add(url)
                html = response.text

                if "login.php" in str(response.url) and len(self.visited) > 1:
                    print(f"[CRAWL] Redirigé vers login — session expirée")
                    continue

                self.results["pages"].append({
                    "url": url,
                    "status": response.status_code,
                    "headers": dict(response.headers)
                })

                forms = self.extract_forms(html, url)
                self.results["forms"].extend(forms)

                params = self.extract_get_params(url)
                if params:
                    self.results["inputs"].append({
                        "url": url,
                        "params": params
                    })

                if len(self.visited) == 1:
                    techs = self.detect_technologies(dict(response.headers), html)
                    self.results["technologies"].extend(techs)

                links = self.extract_links(html, url)
                for link in links:
                    if link not in self.visited:
                        self.to_visit.append(link)

                await asyncio.sleep(0.3)

            except Exception as e:
                print(f"[CRAWL] Erreur sur {url} : {type(e).__name__} — {e}")
                continue

        print(f"[CRAWL] Terminé — {len(self.visited)} pages visitées")
        return self.results

    async def crawl(self) -> dict:
        """Crawl autonome avec son propre client httpx"""
        async with httpx.AsyncClient(
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            follow_redirects=True,
            timeout=10.0,
            verify=False
        ) as client:
            if self.auth:
                success = await self.authenticate(client)
                if not success:
                    print("[CRAWL] Abandon — authentification échouée")
                    return self.results
            return await self.crawl_with_client(client)