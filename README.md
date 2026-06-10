# 🔍 VulnScanner — Web Application Vulnerability Scanner

Outil automatisé de détection de vulnérabilités web avec génération de rapport PDF professionnel.

## Fonctionnalités

- **Crawler authentifié** — parcourt automatiquement le site (supporte les sessions PHP/CSRF)
- **Scanner XSS** — détection par réflexion de payloads dans les formulaires et paramètres GET
- **Scanner SQLi** — détection par erreurs SQL et analyse comportementale (blind SQLi)
- **Analyse des headers** — vérifie CSP, HSTS, X-Frame-Options, etc.
- **CVE Lookup** — corrélation automatique avec la base NVD/NIST en temps réel
- **Rapport PDF** — rapport professionnel 8 pages généré automatiquement

## Stack technique

| Composant | Technologie |
|-----------|-------------|
| Backend API | FastAPI + Uvicorn |
| Crawler | httpx + BeautifulSoup4 |
| Génération PDF | WeasyPrint + Jinja2 |
| CVE Lookup | API NVD NIST |
| Base de données | SQLModel + SQLite |

## Installation

```bash
# 1. Cloner le repo
git clone https://github.com/Anais558/vuln-scanner
cd vuln-scanner

# 2. Créer l'environnement virtuel
python -m venv venv --without-pip
.\venv\Scripts\activate        # Windows
source venv/bin/activate       # Linux/Mac

# 3. Installer pip et les dépendances
python -m ensurepip --upgrade
pip install -r requirements.txt

# 4. Lancer le serveur
uvicorn backend.main:app --reload
```

## Cible de test — DVWA (Docker)

```bash
docker run -d -p 8080:80 vulnerables/web-dvwa
# Ouvrir http://localhost:8080/setup.php → "Create / Reset Database"
```

## Utilisation

Ouvre http://localhost:8000/docs (Swagger UI) et appelle **POST /report** :

```json
{
  "target": "http://localhost:8080",
  "modules": ["xss", "sqli", "headers"],
  "auth": {
    "login_url": "http://localhost:8080/login.php",
    "username": "admin",
    "password": "password"
  }
}
```

Le rapport PDF se télécharge automatiquement.

## Résultats sur DVWA

| Type | Sévérité | Count |
|------|----------|-------|
| SQLi | Critical | 2 |
| XSS | High | 6 |
| Missing Headers | High/Medium/Low | 6 |
| Information Disclosure | Low | 1 |
| CVE (Apache 2.4.25) | Medium/High | 3 |

## Structure du projet
vuln-scanner/
├── backend/
│   ├── main.py              # FastAPI — endpoints /scan et /report
│   ├── crawler/crawler.py   # Crawler avec auth CSRF
│   ├── scanner/
│   │   ├── xss.py           # Détection XSS
│   │   ├── sqli.py          # Détection SQLi
│   │   └── headers.py       # Analyse headers HTTP
│   ├── cve/nvd.py           # Lookup CVE via API NVD
│   └── report/
│       ├── generator.py     # Génération PDF WeasyPrint
│       └── template.html    # Template Jinja2
└── requirements.txt

## Avertissement légal

Cet outil est destiné à des fins éducatives et de tests sur des systèmes dont vous êtes propriétaire ou pour lesquels vous avez une autorisation écrite. Toute utilisation non autorisée est illégale.

## Auteur

**Gifty** — Étudiant en AppSec & Web Pentesting @ HESTIM