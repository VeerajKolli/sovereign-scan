from pathlib import Path
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from scanner.domain import scan_domain
from scanner.pdf_report import generate_pdf_bytes

app = FastAPI(title="SovereignScan NL")
TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.post("/scan", response_class=HTMLResponse)
async def run_scan(request: Request, target: str = Form(...)):
    clean_domain = target.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    report = scan_domain(clean_domain)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"report": report, "target": clean_domain},
    )

@app.get("/report/{target}.pdf")
async def download_pdf(target: str, lang: str = "nl"):
    report = scan_domain(target)
    pdf_bytes = generate_pdf_bytes(report, lang=lang)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sovereignty-audit-{target}.pdf"'},
    )
