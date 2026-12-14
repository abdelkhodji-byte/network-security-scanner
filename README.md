# Network Security Scanner

**A professional Django + Django REST Framework platform for authorized network reconnaissance, vulnerability assessment, scan history, alerts, reporting, and an AI-assisted security chatbot.**

> **Authorized use only.** Scan only systems and networks you own or have explicit permission to test. `allow_public` changes technical target validation; it does not create legal or ethical authorization.

![Network Security Scanner architecture](docs/images/architecture.svg)

## Screenshots

> **Screenshot scope note:** The supplied images show a broader SOC dashboard with assets, incidents, log import, alerts, and attack simulations, alongside views related to this scanner. They are included as project context. Only the **Enterprise Recon Modules** view below maps directly to the scanning source code in this repository.

### SOC dashboard overview

![SOC dashboard overview](docs/images/dashboard.png)

*Dashboard showing alert trends, open incidents, monitored assets, detection rules, and recent security events.*

### Security operations login

![Security operations login](docs/images/login.png)

*Authentication screen for the security operations console.*

### Alert monitoring

![Alert monitoring](docs/images/alerts.png)

*Detection alerts with severity, alert type, source IP, status, and filtering.*

![Alert detail and evidence](docs/images/alertdetail.png)

*Detailed alert view with rule information, severity, status, IP metadata, related events, and evidence.*

### Incident investigations

![Incident investigations](docs/images/incident.png)

*Incident queue with severity, status, type, source IP, creation date, and filtering.*

### Monitored assets

![Monitored assets](docs/images/assets.png)

*Asset inventory showing hostnames, IP addresses, operating systems, asset types, and status.*

### Log import and analysis

![Log import and analysis](docs/images/import.png)

*Log-file import view with expected event format and recognized event types.*

### Attack simulations

![Attack simulations](docs/images/simul.png)

*Detection-testing scenarios with target IP, generated events, simulation history, status, and alert counts.*

### Reports

![Reports and export](docs/images/report.png)

*Reporting view with total events, open alerts, incidents, severity breakdown, and PDF export.*

### Network scanner modules

![Enterprise recon modules](docs/images/additional_view.png)

*Modular reconnaissance interface for CIDR targets and selective network/security modules. This view corresponds to the scanning functionality in this repository.*

## Overview

Network Security Scanner provides a role-protected web dashboard and API for orchestrating security assessments. It combines Nmap, WhatWeb, Nuclei, scan-specific modules, persistent scan history, risk analysis, alerts, and PDF/HTML reporting. An optional chatbot uses a hosted AI model to assist security analysis.

The application is built with:

- **Python 3.10+**
- **Django 5.x**
- **Django REST Framework**
- **SQLite** for development and persistence
- **Bootstrap 5**, **Chart.js**, HTML/CSS, and JavaScript
- **Nmap**
- **WhatWeb** and **Nuclei** for web checks when installed
- **ReportLab** and **WeasyPrint** for reports when available
- **Groq API** for the optional chatbot

## Key Features

### Scanning

- Single-host **IPv4** and **CIDR** targets
- Strict target, module, port, and scan-type validation
- Private-network targets by default; explicit `allow_public` support
- Independent module execution with per-module status, output, errors, duration, commands, and parsed findings
- Partial-result handling: one failed module does not discard results from other modules
- Scan persistence in `ScanResult`
- Scan alerts and risk scoring (`HIGH`, `MEDIUM`, `LOW`)
- Network host discovery
- Service and version detection
- Vulnerability assessment
- Web scanning
- Custom port scans
- Scan history, pagination, statistics, alert history, and per-scan reports

### Single-Host Modules

- `fast_scan` — quick port discovery
- `service_detection` — service and version identification
- `vulnerability_scan` — Nmap vulnerability NSE scripts
- `web_scan` — WhatWeb + Nuclei web checks when available
- `custom_ports` — scanning a validated comma-separated port list

### Network / CIDR Modules

- `host_discovery`
- `network_audit`
- `camera_scan`
- `smb_audit`
- `rdp_scan`
- `database_scan`
- `web_server_scan`
- `printer_scan`
- `ssh_scan`
- `telnet_scan`

### Reporting

- PDF report: `/api/report/<scan_id>/`
- HTML audit report: `/api/report-html/<scan_id>/`
- Plain-text audit summary: `/api/audit-report/<scan_id>/`
- Downloadable network report: `/api/network-report/<scan_id>/`
- Findings include port, protocol, state, service, risk, evidence, recommendations, and remediation context where available
- ReportLab fallback when richer PDF rendering is unavailable

### Access Control

Three roles are supported:

| Role | Intended access |
|---|---|
| `admin` | Full administration, scan launch, reports, user/channel administration |
| `analyst` | Scan launch and reports |
| `user` | Authenticated read access according to endpoint permissions |

Scan launching requires `admin` or `analyst`. Administration uses Django authentication plus application profile roles. Several APIs require authentication; test endpoint-specific permissions before deployment.

### AI Chatbot

- Conversational security assistance
- Recent conversation context (last 10 messages)
- Rate-limit handling
- Clear-history endpoint
- Groq `llama-3.1-8b-instant` integration

**Do not paste secrets, private incident data, or sensitive customer data into the chatbot unless your data-handling policy permits it.**

## Architecture

```text
Browser Dashboard
      │
      ▼
Django + DRF API
      │
      ├── Authentication + RBAC
      ├── Scan Validation
      ├── ScanOrchestrator
      │     ├── Nmap
      │     ├── Service Detection
      │     ├── Vulnerability Checks
      │     ├── WhatWeb
      │     ├── Nuclei
      │     └── Specialized Network Modules
      ├── Scan Results + Alerts
      ├── Statistics
      ├── PDF / HTML Reporting
      └── AI Chatbot
            │
            ▼
SQLite / production database
```

### Project Structure

```text
core/                  Django project configuration and URL routing
scanner/               Scanner API, models, serializers, services, templates, tests
scanner/services/      Scan orchestration, validation, Nmap, pentest, reporting
chatbot/               AI chatbot API, service, templates
scanner/migrations/    Scanner database migrations
chatbot/migrations/    Chatbot database migrations
manage.py              Django management entrypoint
requirements.txt       Python dependencies
```

## Requirements

### Python / Application

- Python 3.10+
- Django `>=5.0,<6.0`
- Django REST Framework `>=3.15,<4.0`
- ReportLab `>=4.2,<5.0`
- `python-dotenv`
- `requests`

### System Tools

Required:

```bash
nmap
```

Required for launching scans but optional for non-scanning tests:

```bash
nmap curl bash
```

Optional web-scan enhancements:

```bash
whatweb
nuclei
```

Optional richer PDF rendering:

```bash
weasyprint
```

On Kali / Debian / Ubuntu:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap curl
```

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
cd YOUR_REPOSITORY

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt

cp .env.example .env  # only after providing a secure example file
```

Create a secure `.env`; **never commit real secrets**:

```dotenv
DJANGO_SECRET_KEY=replace-with-a-long-random-secret
GROQ_API_KEY=replace-with-your-key
```

**Current implementation:** `SECRET_KEY` reads `DJANGO_SECRET_KEY` or `SECRET_KEY`; `GROQ_API_KEY` reads `GROQ_API_KEY`. `SECRET_KEY` retains an insecure local placeholder fallback, and `DEBUG=True` / `ALLOWED_HOSTS=["*"]` remain hardcoded. Configure secure production values and **remove any previously exposed API key from source history**; revoking/rotating that key at the provider is still required.

```bash
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open `http://127.0.0.1:8000/`.

## Configuration

Recommended production settings:

```dotenv
DJANGO_SECRET_KEY=...
DJANGO_DEBUG=false
DJANGO_ALLOWED_HOSTS=your-domain.example,www.your-domain.example
GROQ_API_KEY=...
```

Recommended code hardening:

```python
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.getenv("DJANGO_DEBUG", "false").lower() == "true"
ALLOWED_HOSTS = os.getenv("DJANGO_ALLOWED_HOSTS", "").split(",")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
```

Also enable secure cookies, CSRF protection, HTTPS, host restrictions, logging, backups, least-privilege OS permissions, and appropriate rate limiting. The chatbot endpoints shown in this codebase are CSRF-exempt; production deployment must review authentication, CSRF, rate limiting, data retention, and provider policy.

## API Examples

Scanner API requests require authentication; browser session requests also require Django CSRF protection. The chatbot page requires login, but the current chatbot `POST` / clear endpoints are CSRF-exempt and do not independently require login; add authentication, CSRF protection, and rate limiting before production.

### Fast scan

```bash
curl -X POST http://127.0.0.1:8000/api/scan/ \
  -H 'Content-Type: application/json' \
  -H 'X-CSRFToken: YOUR_CSRF_TOKEN' \
  -b 'sessionid=YOUR_SESSION_ID; csrftoken=YOUR_CSRF_TOKEN' \
  -d '{
    "target": "192.168.1.100",
    "modules": ["fast_scan"],
    "allow_public": false
  }'
```

### Service detection + custom ports

```json
{
  "target": "192.168.1.100",
  "modules": ["service_detection", "custom_ports"],
  "ports": "22,80,443,8080",
  "allow_public": false
}
```

### Network discovery

```json
{
  "target": "192.168.1.0/24",
  "modules": ["host_discovery"],
  "allow_public": false
}
```

### Web scan

```json
{
  "target": "example.com",
  "modules": ["web_scan"],
  "allow_public": false
}
```

Only scan targets for which you have authorization. `allow_public` must not be used as a substitute for permission.

### Other Endpoints

```text
POST /api/scan/
POST /api/modular-scan/
POST /api/scan/modular/
GET  /api/scans/
GET  /api/alerts/
GET  /api/stats/
POST /api/discovery/
GET  /api/report/<scan_id>/
GET  /api/report-html/<scan_id>/
GET  /api/audit-report/<scan_id>/
GET  /api/network-report/<scan_id>/
GET  /api/scan-jobs/<job_id>/

POST /chatbot/api/message/
POST /chatbot/api/clear/
```

`POST /api/discovery/` accepts a `network` CIDR value.

## Testing

```bash
source .venv/bin/activate
python manage.py test
```

Run tests without creating scans against real networks. Use test doubles/mocks for Nmap, Nuclei, WhatWeb, Groq, and filesystem side effects.

**Verified:** `python manage.py test` — **29 tests passed**; system check identified no issues.

## Security and Data Hygiene

Before publishing or deploying:

1. **Rotate/revoke every credential that was ever committed, printed, or placed in `.env`**, especially any previously exposed Groq key. Source no longer hardcodes it, but exposure isn't undone by a source patch.
2. Remove secrets from Git history, not just the latest commit.
3. Move `SECRET_KEY`, `GROQ_API_KEY`, and deployment settings to environment variables or a secrets manager.
4. Replace `DEBUG=True`, `ALLOWED_HOSTS=["*"]`, and insecure keys.
5. Review every scan/report permission; object-level authorization must prevent access to other users' results.
6. Run scans only against authorized private/internal or explicitly permitted targets.
7. Review shell-out code, generated commands, output rendering, upload handling, and third-party scanner updates.
8. Do not publish generated `pentest_reports`, scan results, database contents, logs, or customer data.
9. Keep reports access-controlled and apply retention policies.
10. Use `.gitignore`, dependency scanning, secret scanning, tests, CI, backups, and a security review.

### Do not commit

```text
.env
.venv/
.venv-1/
venv/
path/
__pycache__/
*.pyc
db.sqlite3
*.sqlite3
.DS_Store
pentest_reports/
media/
logs/
scan_results/
```

## Current Limitations

- Development configuration is not production-hardened.
- SQLite is intended for development unless separately configured.
- Some scan modules depend on external tools and require elevated scanning privileges in real environments.
- `scan.sh` contains additional standalone offensive/reconnaissance capabilities; do not invoke it on unauthorized targets. The DRF API exposes a restricted module set.
- AI chatbot requires `GROQ_API_KEY`, `requests`, and compliant handling of sensitive data.
- No project screenshot was present in the repository; a professional architecture diagram can supplement a real redacted dashboard screenshot.

## License

No license has been selected. Choose an appropriate open-source license (for example MIT, Apache-2.0, or GPL-3.0) before publishing, or keep the repository private.
