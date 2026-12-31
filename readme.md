# 🇳🇱🇪🇺 Sovereign Scan

**CLI & Web Scanner to detect US CLOUD Act exposure, hidden SaaS subprocessors, and NIS2 supply-chain risks in Dutch & EU domains and repositories.**

Built for engineering teams, CISOs, and compliance officers navigating **NIS2**, **GDPR**, and the **EU Data Act**.

---

## Why Sovereign Scan?
Many European companies believe their data stays in the EU simply because they select an `eu-west` region. In reality:
- **US CLOUD Act Exposure:** Hosting infrastructure, DNS, or email on US-headquartered hyperscalers (AWS, GCP, Azure) subjects metadata and corporate data to extraterritorial US jurisdiction.
- **Hidden SaaS Subprocessors:** Hardcoded API endpoints (OpenAI, Auth0, Stripe, Twilio) silently route user data outside the EEA.
- **Vendor Lock-in (EU Data Act):** Proprietary managed services create high switching friction when migrating to sovereign European infrastructure.

---

## Features
* **`domain` Scanner:** Inspects public DNS records (`A`, `NS`, `MX`), IP ASN ownership, and jurisdiction to flag US CLOUD Act exposure vs. sovereign EEA/NL hosting.
* **`repo` Scanner:** Audits Terraform (`.tf`), Kubernetes/YAML, `.env`, and application source files for non-EEA cloud regions, proprietary lock-in resources, and US SaaS API endpoints—complete with **Dutch & EU alternatives**.
* **Sovereignty Scoring:** Generates a `0–100` posture score to benchmark compliance readiness.

---

## Quickstart

### Installation
```bash
git clone https://github.com
cd sovereign-scan
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e .
```

### 1. Scan a Public Domain
Audit external infrastructure, DNS, and mail routing for US jurisdiction exposure:
```bash
sovereign-scan domain bol.com
```
```text
Sovereignty Score: 65/100                                             
┏━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Layer             ┃ Target                        ┃ Assessment                                                  ┃
┡━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Web Hosting (A)   │ 79.170.100.62                 │ HIGH RISK: Google Cloud / Workspace (US CLOUD Act Exposure) │
│ DNS Provider (NS) │ ns-cloud-c1.googledomains.com │ HIGH RISK: Google Cloud / Workspace (US CLOUD Act Exposure) │
│ Email Server (MX) │ pro-mail-mx-004.bol.com       │ SOVEREIGN / EEA-CH: BOL-COM - bol.com BV, NL (NL)           │
└───────────────────┴───────────────────────────────┴─────────────────────────────────────────────────────────────┘
```

### 2. Scan a Codebase / Infrastructure Repository
Detect non-EEA regions, vendor lock-in, and US SaaS dependencies before deployment:
```bash
sovereign-scan repo --path ./samples
```
```text
Sovereignty Score: 70/100                                                      
┏━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Rule    ┃ Location          ┃ Assessment                                       ┃ Dutch / EU Alternative                           ┃
┡━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ SOV-001 │ samples\main.tf:2 │ [HIGH] Non-EEA cloud region detected (violates   │ eu-west-4 (Netherlands) / Scaleway (NL/FR) /     │
│         │                   │ EU data residency).                              │ Leaseweb (NL)                                    │
│         │                   │ region = "us-east-1"                             │                                                  │
│ SOV-002 │ samples\main.tf:5 │ [MEDIUM] Proprietary hyperscaler service         │ Keycloak (Auth) / PostgreSQL on UpCloud or       │
│         │                   │ detected (increases EU Data Act exit friction).  │ Hetzner                                          │
│         │                   │ resource "aws_cognito_user_pool" "users" {       │                                                  │
└─────────┴───────────────────┴──────────────────────────────────────────────────┴──────────────────────────────────────────────────┘
```

---

## Roadmap
- [x] **Sprint 1:** Core CLI (`domain` & `repo` scanners), ASN/DNS jurisdiction lookup, Terraform/code rules engine.
- [ ] **Sprint 2:** CI/CD integration (`--format json` / `--fail-under 80` exit codes for GitHub Actions & GitLab CI).
- [ ] **Sprint 3:** Web frontend & automated PDF/HTML **NIS2 Subprocessor Audit Report** generator.
- [ ] **Sprint 4:** `package.json`, `requirements.txt`, and `Dockerfile` supply-chain telemetry scanner.

---

## License
MIT
