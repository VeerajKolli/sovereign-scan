import re
from pathlib import Path

RULES = [
    {
        "id": "SOV-001",
        "pattern": r"(us-east-|us-west-|ap-|sa-|ca-central-)",
        "severity": "HIGH",
        "message": "Non-EEA cloud region detected (violates EU data residency).",
        "alternative": "eu-west-4 (Netherlands) / Scaleway (NL/FR) / Leaseweb (NL)",
    },
    {
        "id": "SOV-002",
        "pattern": r'resource\s+"(aws_cognito_|aws_dynamodb_|google_firebase_|azurerm_)',
        "severity": "MEDIUM",
        "message": "Proprietary hyperscaler service detected (increases EU Data Act exit friction).",
        "alternative": "Keycloak (Auth) / PostgreSQL on UpCloud or Hetzner",
    },
    {
        "id": "SOV-003",
        "pattern": r"(api\.openai\.com|api\.anthropic\.com|auth0\.com|sentry\.io|api\.stripe\.com|api\.twilio\.com)",
        "severity": "HIGH",
        "message": "US SaaS API endpoint hardcoded (requires GDPR/NIS2 subprocessor audit).",
         "alternative": "Mistral AI (FR) / Self-hosted Sentry / Adyen or Mollie (NL)",
    },
]


def scan_directory(path: Path) -> list[dict]:
    results = []
    ignore_dirs = {".git", ".venv", "node_modules", "__pycache__"}

    for file_path in path.rglob("*"):
        if any(part in ignore_dirs for part in file_path.parts) or not file_path.is_file():
            continue
        if file_path.suffix not in {".tf", ".yaml", ".yml", ".json", ".py", ".ts", ".js", ".env"}:
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            for line_num, line in enumerate(content.splitlines(), start=1):
                for rule in RULES:
                    if re.search(rule["pattern"], line):
                        results.append({
                            "rule": rule["id"],
                            "severity": rule["severity"],
                            "file": f"{file_path}:{line_num}",
                            "message": rule["message"],
                            "snippet": line.strip()[:80],
                            "alternative": rule["alternative"],
                        })
        except Exception:
            continue

    return results
