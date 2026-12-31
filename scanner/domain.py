import socket
import dns.resolver
import httpx
from bs4 import BeautifulSoup
from ipwhois import IPWhois

US_HYPERSCALERS = {
    "AMAZON": ("AWS (US CLOUD Act Exposure)", "Cyso Cloud, Leafcloud, or Scaleway (EU)"),
    "MICROSOFT": ("Microsoft Azure / M365 (US CLOUD Act Exposure)", "Nextcloud (EU-hosted) or Open Cloud Alliance"),
    "GOOGLE": ("Google Cloud / Workspace (US CLOUD Act Exposure)", "Cyso Cloud / Leafcloud / Proton Business"),
    "CLOUDFLARE": ("Cloudflare CDN/DNS (US Entity)", "Bunny.net (EU) or TransIP / SIDN DNS"),
    "FASTLY": ("Fastly CDN (US Entity)", "Bunny.net (Slovenia/EU)"),
    "DIGITALOCEAN": ("DigitalOcean (US Entity)", "TransIP (NL) or Hetzner (DE/FI)"),
    "AKAMAI": ("Akamai (US Entity)", "Bunny.net (EU)"),
}

SPF_SAAS_SIGNATURES = {
    "https://outlook.com": ("Microsoft 365 (US)", "Sovereign Exchange / Proton Mail / Mailbox.org"),
    "_https://google.com": ("Google Workspace (US)", "Proton Business / Mailbox.org / Nextcloud"),
    "servers.mcsv.net": ("Mailchimp (US)", "Brevo (France) or Laposta (Netherlands)"),
    "https://mandrillapp.com": ("Mailchimp Transactional (US)", "Scaleway TEM (France) or Lettermint (NL)"),
    "sendgrid.net": ("Twilio SendGrid (US)", "Scaleway TEM (France) or Lettermint (NL)"),
    "amazonses.com": ("Amazon SES (US)", "Scaleway TEM (France)"),
    "https://zendesk.com": ("Zendesk (US)", "Trengo (Netherlands) or Crisp (France)"),
    "spf.hubspotemail.net": ("HubSpot (US)", "Pipedrive (Estonia/EU) or Teamleader (Belgium)"),
    "_https://salesforce.com": ("Salesforce (US)", "Teamleader (Belgium) or SuperOffice (Norway/EU)"),
}

WEB_TRACKER_SIGNATURES = {
    "googletagmanager.com": ("Google Tag Manager (US)", "Self-hosted Matomo Tag Manager"),
    "google-analytics.com": ("Google Analytics (US)", "Plausible Analytics (EU) or Simple Analytics (NL)"),
    "connect.facebook.net": ("Meta Pixel (US)", "Remove or use server-side EU consent proxy"),
    "https://hs-scripts.com": ("HubSpot Tracking (US)", "Plausible Analytics (EU)"),
    "widget.intercom.io": ("Intercom Chat (US)", "Crisp Chat (France) or Trengo (NL)"),
    "https://hotjar.com": ("Hotjar (US)", "Matomo Heatmaps (Self-hosted/EU)"),
    "https://stripe.com": ("Stripe JS (US)", "Mollie (Amsterdam, NL)"),
    "https://googleapis.com": ("Google Fonts CDN (US IP Leakage)", "Self-hosted fonts or Bunny Fonts (EU)"),
}

def get_asn_org(ip: str) -> tuple[str, str]:
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(depth=1)
        org = res.get("asn_description", "Unknown")
        country = res.get("asn_country_code", "??")
        return org, country
    except Exception:
        return "Lookup Failed", "??"

def classify_org(org_name: str, country: str) -> tuple[str, str]:
    upper = org_name.upper()
    for key, (label, alternative) in US_HYPERSCALERS.items():
        if key in upper:
            return f"HIGH RISK: {label}", alternative
    if country == "US":
        return f"HIGH RISK: US-registered ASN ({org_name})", "TransIP, Cyso Cloud, or Leafcloud (NL)"
    if country in {"NL", "DE", "FR", "BE", "SE", "FI", "IE", "LU", "AT", "DK", "ES", "IT", "PL", "CH"}:
        return f"SOVEREIGN / EEA-CH: {org_name} ({country})", "None needed (Compliant)"
    return f"REVIEW: {org_name} ({country})", "Verify GDPR adequacy / subprocessor DPA"

def scan_domain(domain: str) -> dict:
    findings = []
    score = 100

    # 1. Web Hosting (A records) - deduct once per layer
    web_penalized = False
    try:
        for rdata in dns.resolver.resolve(domain, "A"):
            ip = rdata.to_text()
            org, country = get_asn_org(ip)
            status, alt = classify_org(org, country)
            if "HIGH RISK" in status and not web_penalized:
                score -= 25
                web_penalized = True
            findings.append({"layer": "Web Hosting (A)", "target": ip, "detail": status, "alternative": alt})
    except Exception as e:
        findings.append({"layer": "Web Hosting (A)", "target": domain, "detail": f"No A record ({e})", "alternative": "-"})

    # 2. Nameservers (NS records) - deduplicated by provider & penalized once
    ns_penalized = False
    seen_ns_statuses = set()
    try:
        for rdata in dns.resolver.resolve(domain, "NS"):
            ns_host = rdata.target.to_text().rstrip(".")
            ns_ip = socket.gethostbyname(ns_host)
            org, country = get_asn_org(ns_ip)
            status, alt = classify_org(org, country)
            if "HIGH RISK" in status and not ns_penalized:
                score -= 10
                ns_penalized = True
            if status not in seen_ns_statuses:
                seen_ns_statuses.add(status)
                findings.append({"layer": "DNS Provider (NS)", "target": ns_host, "detail": status, "alternative": alt})
    except Exception:
        pass

    # 3. Mail Servers (MX records) - deduplicated by provider & penalized once
    mx_penalized = False
    seen_mx_statuses = set()
    try:
        for rdata in dns.resolver.resolve(domain, "MX"):
            mx_host = rdata.exchange.to_text().rstrip(".")
            mx_ip = socket.gethostbyname(mx_host)
            org, country = get_asn_org(mx_ip)
            status, alt = classify_org(org, country)
            if "HIGH RISK" in status and not mx_penalized:
                score -= 20
                mx_penalized = True
            if status not in seen_mx_statuses:
                seen_mx_statuses.add(status)
                findings.append({"layer": "Email Server (MX)", "target": mx_host, "detail": status, "alternative": alt})
    except Exception:
        pass

    # 4. SPF TXT Records (Hidden US SaaS subprocessors)
    try:
        for rdata in dns.resolver.resolve(domain, "TXT"):
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=spf1"):
                for sig, (vendor, alt) in SPF_SAAS_SIGNATURES.items():
                    if sig in txt:
                        score -= 10
                        findings.append({
                            "layer": "Subprocessor (SPF)",
                            "target": sig,
                            "detail": f"HIGH RISK: Third-party US SaaS -> {vendor}",
                            "alternative": alt,
                        })
    except Exception:
        pass

    # 5. Homepage Third-Party Scripts & Trackers
    try:
        resp = httpx.get(f"https://{domain}", follow_redirects=True, timeout=8.0)
        soup = BeautifulSoup(resp.text, "html.parser")
        external_urls = [
            tag.get("src") or tag.get("href") or ""
            for tag in soup.find_all(["script", "link", "iframe"])
        ]
        detected = set()
        for url in external_urls:
            for sig, (vendor, alt) in WEB_TRACKER_SIGNATURES.items():
                if sig in url and sig not in detected:
                    detected.add(sig)
                    score -= 5
                    findings.append({
                        "layer": "Frontend Script",
                        "target": sig,
                        "detail": f"HIGH RISK: US Client-Side Tracker/CDN -> {vendor}",
                        "alternative": alt,
                    })
    except Exception:
        pass

    return {"domain": domain, "score": max(score, 0), "findings": findings}
