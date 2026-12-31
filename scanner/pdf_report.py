from datetime import datetime
from fpdf import FPDF

def generate_pdf_bytes(report: dict, lang: str = "nl") -> bytes:
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    # Title
    title = "Digitale Soevereiniteit & NIS2 Audit" if lang == "nl" else "Digital Sovereignty & NIS2 Audit"
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, title, ln=True)

    # Metadata
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 116, 139)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M CET")
    pdf.cell(0, 6, f"Target: {report['domain']}  |  Generated: {generated_at}", ln=True)
    pdf.ln(6)

    # Score Banner
    score_label = "Soevereiniteitsscore" if lang == "nl" else "Sovereignty Score"
    pdf.set_fill_color(241, 245, 249)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 12, f"  {score_label}: {report['score']} / 100", fill=True, ln=True)
    pdf.ln(8)

    # Findings List
    for item in report["findings"]:
        is_risk = "HIGH RISK" in item["detail"]
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(0, 6, f"{item['layer']} - {item['target']}", ln=True)

        pdf.set_font("Helvetica", "B", 10)
        if is_risk:
            pdf.set_text_color(185, 28, 28)
        else:
            pdf.set_text_color(21, 128, 61)
        pdf.multi_cell(0, 6, item["detail"])

        alt = item.get("alternative", "")
        if alt and alt != "None needed (Compliant)":
            pdf.set_font("Helvetica", "I", 9)
            pdf.set_text_color(146, 64, 14)
            alt_prefix = "NL / EU Alternatief" if lang == "nl" else "NL / EU Alternative"
            pdf.multi_cell(0, 5, f"{alt_prefix}: {alt}")

        pdf.ln(4)

    return bytes(pdf.output())
