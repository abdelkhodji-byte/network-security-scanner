from __future__ import annotations

from html import escape
import json
from io import BytesIO

from .nmap_service import calculate_risk_score, parse_nmap_output

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


def _normalize_row(item: dict[str, object]) -> tuple[str, str, str, str, str]:
    port = str(item.get("port") or "-")
    protocol = str(item.get("protocol") or "-").upper()
    state = str(item.get("state") or "unknown").lower()
    service = str(item.get("service") or "unknown")
    risk = str(item.get("risk") or "LOW").upper()
    return (port, protocol, state, service, risk)


def _structured_rows(findings: list[dict[str, object]]) -> list[tuple[str, str, str, str, str]]:
    seen: set[tuple[str, str, str, str, str]] = set()
    rows: list[tuple[str, str, str, str, str]] = []

    for item in findings:
        if item.get("port") is None:
            continue
        row = _normalize_row(item)
        if row in seen:
            continue
        seen.add(row)
        rows.append(row)

    rows.sort(key=lambda value: (value[0] == "-", int(value[0]) if value[0].isdigit() else 99999, value[1]))
    return rows


def _build_table_data(rows: list[tuple[str, str, str, str, str]]) -> list[list[str]]:
    header = ["Port", "Protocole", "Etat", "Service", "Risque"]
    if not rows:
        return [header, ["-", "-", "-", "Aucune donnee", "LOW"]]
    return [header, *[list(row) for row in rows]]


def _styled_table(data: list[list[str]], width_mm: float) -> Table:
    col_widths = [22 * mm, 28 * mm, 26 * mm, width_mm * mm - 115 * mm, 24 * mm]
    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F8FAFC"), colors.white]),
                ("ALIGN", (0, 0), (2, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def _build_fallback_pdf(scan_result, rows: list[tuple[str, str, str, str, str]]) -> bytes:
    # Minimal fallback if reportlab is unavailable: valid but plain PDF text.
    lines = [
        "Rapport Nmap",
        f"IP: {scan_result.ip}",
        f"Date: {scan_result.date.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "Port | Protocole | Etat | Service | Risque",
    ]
    lines.extend(" | ".join(row) for row in rows or [("-", "-", "-", "Aucune donnee", "LOW")])
    escaped_lines = [
        line.encode("latin-1", errors="ignore").replace(b"(", b"\\(").replace(b")", b"\\)")
        for line in lines
    ]

    stream_parts = [b"BT", b"/F1 10 Tf", b"14 TL", b"40 780 Td"]
    for index, raw_line in enumerate(escaped_lines):
        if index == 0:
            stream_parts.append(b"(" + raw_line + b") Tj")
        else:
            stream_parts.append(b"T* (" + raw_line + b") Tj")
    stream_parts.append(b"ET")
    stream = b"\n".join(stream_parts)

    objects = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    objects.append(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n")
    objects.append(f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("latin-1") + stream + b"\nendstream\nendobj\n")
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    out = BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for obj in objects:
        offsets.append(out.tell())
        out.write(obj)
    xref = out.tell()
    out.write(b"xref\n0 6\n0000000000 65535 f \n")
    for offset in offsets:
        out.write(f"{offset:010d} 00000 n \n".encode("latin-1"))
    out.write(f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode("latin-1"))
    return out.getvalue()


def _extract_nmap_text(result_str: str) -> str:
    """Extract raw nmap text from JSON modular scan result or return as-is."""
    try:
        data = json.loads(result_str)
        if isinstance(data, dict) and "modules" in data:
            parts = []
            for mod_name, mod in data["modules"].items():
                raw = mod.get("raw_output") or mod.get("output") or mod.get("stdout") or ""
                if raw:
                    parts.append(raw)
            return "\n".join(parts)
    except (json.JSONDecodeError, TypeError, AttributeError):
        pass
    return result_str


def build_scan_report_pdf(scan_result) -> bytes:
    raw_nmap = _extract_nmap_text(scan_result.result or "")

    try:
        from weasyprint import HTML

        html_content = build_scan_audit_report_html(
            str(scan_result.ip),
            raw_nmap,
            scan_result.date.strftime("%Y-%m-%d %H:%M:%S"),
        )
        return HTML(string=html_content).write_pdf()
    except Exception:
        pass

    findings = parse_nmap_output(raw_nmap)
    rows = _structured_rows(findings)

    if not REPORTLAB_AVAILABLE:
        return _build_fallback_pdf(scan_result, rows)

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=14 * mm,
        title=f"Rapport de scan {scan_result.ip}",
    )

    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    heading_style = styles["Heading2"]
    meta_style = ParagraphStyle(
        "MetaStyle",
        parent=styles["BodyText"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#334155"),
    )

    vulnerable_rows = [row for row in rows if row[4] == "HIGH"]
    open_rows = [row for row in rows if row[2] == "open"]

    story = []
    story.append(Paragraph("Rapport Professionnel de Scan Nmap", title_style))
    story.append(Spacer(1, 6))
    story.append(Paragraph(f"<b>Adresse IP :</b> {scan_result.ip}", meta_style))
    story.append(Paragraph(f"<b>Date :</b> {scan_result.date.strftime('%Y-%m-%d %H:%M:%S')}", meta_style))
    story.append(Paragraph(f"<b>Ports ouverts :</b> {len(open_rows)}", meta_style))
    story.append(Paragraph(f"<b>Vulnerabilites :</b> {len(vulnerable_rows)}", meta_style))
    story.append(Spacer(1, 12))

    story.append(Paragraph("1. Ports, Services et Risques", heading_style))
    story.append(Spacer(1, 6))
    story.append(_styled_table(_build_table_data(rows), width_mm=178))
    story.append(Spacer(1, 14))

    story.append(Paragraph("2. Vulnerabilites Detectees", heading_style))
    story.append(Spacer(1, 6))
    story.append(_styled_table(_build_table_data(vulnerable_rows), width_mm=178))

    document.build(story)
    return buffer.getvalue()


SERVICE_IMPACT_MAP: dict[str, str] = {
    "ssh": "Vecteur d'administration distante: une mauvaise configuration peut permettre une prise de controle serveur.",
    "http": "Surface web exposee: risque d'exploitation applicative et de pivot vers le reseau interne.",
    "https": "Service web securise, mais une configuration TLS faible ou une application vulnerable reste exploitable.",
    "mysql": "Base de donnees exposee: risque d'exfiltration de donnees clients et de perte de confidentialite.",
    "mssql": "Base de donnees critique: exposition directe pouvant mener a vol ou alteration de donnees metier.",
    "postgresql": "Stockage metier sensible: un acces non autorise peut compromettre l'integrite des donnees.",
    "rdp": "Acces bureau distant: cible frequente de brute force et de compromission de comptes privilegies.",
    "smb": "Partage reseau: risque de mouvement lateral et d'acces non autorise aux fichiers internes.",
    "ftp": "Transfert de fichiers: protocole souvent mal durci, potentiellement exploitable pour depots malveillants.",
}


def _risk_label_from_score(score_total: int) -> str:
    if score_total >= 8:
        return "HIGH"
    if score_total >= 4:
        return "MEDIUM"
    return "LOW"


def _service_description(service: str, state: str) -> str:
    normalized_service = service.lower()
    if state != "open":
        return f"Service detecte en etat {state}: exposition partielle, a verifier selon la politique firewall."
    return SERVICE_IMPACT_MAP.get(
        normalized_service,
        "Service expose non catalogue: verifier l'utilite metier et durcir la configuration associee.",
    )


def build_scan_audit_report(ip: str, nmap_output: str) -> str:
    findings = parse_nmap_output(nmap_output or "")
    findings_with_port = [item for item in findings if isinstance(item.get("port"), int)]
    findings_with_port.sort(key=lambda item: int(item.get("port") or 0))

    if not findings_with_port:
        return "\n".join(
            [
                "=== EXECUTIVE SUMMARY ===",
                "Overall Risk Level: LOW",
                f"The host {ip} does not expose clearly open services in the provided scan output. Attack surface appears limited.",
                "",
                "=== TECHNICAL DETAILS ===",
                "No open ports or actionable service fingerprints were detected in this scan output.",
                "",
                "=== SECURITY RISKS ===",
                "With no exposed services detected, direct remote intrusion vectors are reduced. Risk remains tied to scan scope limitations (firewall filtering, host-based controls, segmented networks).",
                "",
                "=== RECOMMENDATIONS ===",
                "1. Keep host firewall default-deny and only allow explicitly required flows.",
                "2. Repeat scan from different network vantage points to validate true exposure.",
                "3. Maintain patching cadence and IDS alerting despite low external exposure.",
                "",
                "=== CONCLUSION ===",
                "Current visible posture is controlled with a reduced attack surface; maintain hardening and periodic verification.",
            ]
        )

    score = calculate_risk_score(findings_with_port)
    score_total = int(score.get("score_total") or 0)
    risk_level = _risk_label_from_score(score_total)

    detail_lines = []
    risk_lines = []
    for item in findings_with_port:
        port = item.get("port")
        protocol = str(item.get("protocol") or "tcp").lower()
        state = str(item.get("state") or "unknown").lower()
        service = str(item.get("service") or "unknown")
        description = _service_description(service, state)
        detail_lines.append(f"- {port}/{protocol} | {service} | {state} | {description}")

        item_risk = str(item.get("risk") or "LOW").upper()
        business_impact = (
            "Service exploitable depuis le reseau, avec risque d'intrusion et de propagation."
            if state == "open"
            else "Visibilite partielle; un mauvais filtrage peut laisser une voie d'acces inattendue."
        )
        risk_lines.append(f"- {port}/{protocol} ({service}) -> {item_risk}: {business_impact}")

    open_ports = [item for item in findings_with_port if str(item.get("state") or "").lower() == "open"]
    open_ports_text = ", ".join(f"{item['port']}/{item.get('protocol') or 'tcp'}" for item in open_ports[:8])
    if not open_ports_text:
        open_ports_text = "no clearly open ports"

    recommendation_lines = [
        "1. Close or filter non-essential exposed ports and restrict administrative access by source IP.",
        "2. Update detected services to supported versions and enforce hardening baselines.",
        "3. Activate continuous monitoring (IDS + log correlation) on exposed service ports.",
    ]

    return "\n".join(
        [
            "=== EXECUTIVE SUMMARY ===",
            f"Overall Risk Level: {risk_level}",
            f"Host {ip} exposes {len(open_ports)} open service(s) ({open_ports_text}) with a calculated risk score of {score_total}. This creates concrete intrusion paths that must be reduced by hardening and service minimization.",
            "",
            "=== TECHNICAL DETAILS ===",
            "Port | Service | State | Description",
            *detail_lines,
            "",
            "=== SECURITY RISKS ===",
            *risk_lines,
            "",
            "=== RECOMMENDATIONS ===",
            *recommendation_lines,
            "",
            "=== CONCLUSION ===",
            f"The current exposure level for {ip} is {risk_level}; remediation should prioritize externally reachable services and continuous detection coverage.",
        ]
    )


def _html_risk_class(level: str) -> str:
        normalized = (level or "LOW").upper()
        if normalized == "HIGH":
                return "risk-high"
        if normalized == "MEDIUM":
                return "risk-medium"
        return "risk-low"


def _risk_text(level: str) -> str:
        normalized = (level or "LOW").upper()
        if normalized == "HIGH":
                return "HIGH"
        if normalized == "MEDIUM":
                return "MEDIUM"
        return "LOW"


def _build_vulnerability_rows(findings: list[dict[str, object]]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for item in findings:
        port = item.get("port")
        if not isinstance(port, int):
            continue

        protocol = str(item.get("protocol") or "tcp").lower()
        service = str(item.get("service") or "unknown").lower()
        state = str(item.get("state") or "unknown").lower()
        description = str(item.get("description") or "")
        level = _risk_text(str(item.get("risk") or "LOW"))
        target = f"{port}/{protocol} {service}"

        if state != "open":
            risk_text = "Service visible mais non ouvert: verifier les regles de filtrage et la reduction de surface d'exposition."
            risk_level = "LOW"
        elif service in {"mysql", "mssql", "postgresql"}:
            risk_text = "Service de base de donnees expose: risque eleve d'exfiltration et de compromission de donnees sensibles."
            risk_level = "HIGH"
        elif service in {"rdp", "ssh", "ftp", "smb", "telnet"}:
            risk_text = "Surface d'administration distante exposee: vecteur d'intrusion par brute force ou identifiants compromis."
            risk_level = "HIGH" if service in {"rdp", "telnet"} else "MEDIUM"
        elif service in {"http", "https"}:
            risk_text = "Surface web accessible: risque de failles applicatives et de pivot lateral selon le niveau de hardening."
            risk_level = "MEDIUM"
        else:
            risk_text = "Service expose a profil non standard: valider le besoin metier et renforcer la configuration de securite."
            risk_level = level

        key = (target, risk_text, risk_level)
        if key not in seen:
            seen.add(key)
            rows.append({"target": target, "risk": risk_text, "level": risk_level})

        if description and any(char.isdigit() for char in description):
            version_text = "Version detectee dans la banniere: verifier les CVE associees et planifier une mise a jour corrective."
            version_level = "MEDIUM" if risk_level == "LOW" else risk_level
            version_key = (target, version_text, version_level)
            if version_key not in seen:
                seen.add(version_key)
                rows.append({"target": target, "risk": version_text, "level": version_level})

    return rows[:12]


def build_scan_audit_report_html(ip: str, nmap_output: str, scan_date: str) -> str:
        nmap_output = _extract_nmap_text(nmap_output or "")
        findings = parse_nmap_output(nmap_output)
        findings_with_port = [item for item in findings if isinstance(item.get("port"), int)]
        findings_with_port.sort(key=lambda item: int(item.get("port") or 0))

        risk_summary = calculate_risk_score(findings_with_port)
        risk_level = _risk_text(str(risk_summary.get("global_level") or "LOW"))
        risk_score = int(risk_summary.get("score_total") or 0)
        risk_badge_class = _html_risk_class(risk_level)

        open_findings = [item for item in findings_with_port if str(item.get("state") or "").lower() == "open"]
        if not findings_with_port:
                summary = "Le scan ne montre aucun port exploitable dans la sortie fournie. La surface d'attaque visible est reduite, mais un controle croise depuis d'autres segments reseau reste recommande."
        elif len(open_findings) <= 2:
                summary = "La machine expose un nombre limite de services. Le risque est surtout lie au durcissement des ports ouverts identifies et a la mise a jour des versions detectees."
        else:
                summary = "La cible expose plusieurs services accessibles, ce qui augmente les vecteurs d'intrusion potentiels. Une reduction immediate de la surface d'attaque est prioritaire."

        structured_rows = _structured_rows(findings_with_port)

        rows_html = []
        if structured_rows:
            for port, protocol, state, service, _risk in structured_rows:
                description = escape(_service_description(service, state))
                state_class = "state-open" if state == "open" else "state-closed"
                rows_html.append(
                    "<tr>"
                    f"<td><span class='port-chip'>{escape(port)}/{escape(protocol.lower())}</span></td>"
                    f"<td>{escape(service)}</td>"
                    f"<td><span class='state-pill {state_class}'>{escape(state.upper())}</span></td>"
                    f"<td>{description}</td>"
                    "</tr>"
                )
        else:
            rows_html.append("<tr><td colspan='4'>Aucun service exploitable detecte dans la sortie analysee.</td></tr>")

        vulnerability_rows = _build_vulnerability_rows(findings_with_port)
        vulnerability_html = []
        if vulnerability_rows:
                for entry in vulnerability_rows:
                        level = _risk_text(entry["level"])
                        cls = _html_risk_class(level)
                        vulnerability_html.append(
                                "<tr>"
                                f"<td>{escape(entry['target'])}</td>"
                                f"<td>{escape(entry['risk'])}</td>"
                                f"<td><span class='badge {cls}'>{level}</span></td>"
                                "</tr>"
                        )
        else:
                vulnerability_html.append("<tr><td colspan='3'>Aucune vulnerabilite evidente basee sur ce scan. Maintenir le controle periodique.</td></tr>")

        cards = []
        if vulnerability_rows:
                for entry in vulnerability_rows[:3]:
                        level = _risk_text(entry["level"])
                        cls = _html_risk_class(level)
                        cards.append(
                                "<article class='risk-card'>"
                    f"<div class='card-head'><span class='badge {cls}'>{level}</span><strong>{escape(entry['target'])}</strong></div>"
                                f"<p>{escape(entry['risk'])}</p>"
                                "</article>"
                        )
        else:
                cards.append(
                        "<article class='risk-card'><div class='card-head'><span class='badge risk-low'>LOW</span><strong>Surface reduite</strong></div><p>Aucun service ouvert significatif observe dans la sortie de scan fournie.</p></article>"
                )

        recommendations = [
                "Priorite 1: Fermer ou filtrer les ports non indispensables et restreindre l'acces d'administration par IP source.",
                "Priorite 2: Mettre a jour les services detectes et verifier les CVE applicables aux versions visibles dans les bannieres.",
                "Priorite 3: Renforcer la supervision (journalisation, IDS, alertes) sur les services restes exposes.",
        ]

        return f"""<!DOCTYPE html>
<html lang='fr'>
<head>
    <meta charset='UTF-8' />
    <meta name='viewport' content='width=device-width, initial-scale=1.0' />
    <title>Rapport de Securite - {escape(ip)}</title>
    <style>
        :root {{
            --bg: #070b18;
            --bg-soft: #0a1124;
            --card: rgba(15, 23, 45, 0.96);
            --card-soft: rgba(12, 18, 37, 0.97);
            --ink: #ebf3ff;
            --muted: #9db0d9;
            --border: rgba(107, 132, 201, 0.35);
            --blue: #4ab2ff;
            --cyan: #49e2ff;
            --purple: #9a7bff;
            --green: #49db9f;
            --orange: #f4b455;
            --red: #ff728f;
            --green-bg: rgba(73, 219, 159, 0.18);
            --orange-bg: rgba(244, 180, 85, 0.2);
            --red-bg: rgba(255, 114, 143, 0.2);
        }}
        * {{ box-sizing: border-box; }}
        body {{
            margin: 0;
            font-family: 'Segoe UI', Tahoma, Arial, sans-serif;
            background: radial-gradient(circle at 8% 10%, rgba(74, 178, 255, 0.2), transparent 36%), radial-gradient(circle at 82% 20%, rgba(154, 123, 255, 0.2), transparent 40%), linear-gradient(145deg, #050915 0%, #070b18 45%, #0b1329 100%);
            color: var(--ink);
        }}
        .page {{ max-width: 980px; margin: 24px auto; padding: 0 18px 28px; }}
        .panel {{
            background: linear-gradient(155deg, var(--card), var(--card-soft));
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 18px 20px;
            margin-bottom: 16px;
            box-shadow: 0 12px 28px rgba(3, 8, 25, 0.45);
        }}
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: start;
            gap: 16px;
            border: 1px solid rgba(74, 178, 255, 0.35);
            box-shadow: 0 0 24px rgba(74, 178, 255, 0.16);
        }}
        .title {{ font-size: 30px; margin: 0 0 6px; letter-spacing: 0.3px; color: #f6f9ff; }}
        .meta {{ color: var(--muted); font-size: 14px; margin: 3px 0; }}
        .meta strong {{ color: #d7e7ff; }}
        h2 {{ margin: 0 0 12px; font-size: 20px; color: #e8f2ff; letter-spacing: 0.2px; }}
        p {{ margin: 0 0 10px; line-height: 1.5; color: #e7f0ff; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; table-layout: fixed; }}
        th, td {{ border: 1px solid rgba(107, 132, 201, 0.28); padding: 9px 10px; vertical-align: top; text-align: left; color: #e9f2ff; }}
        th {{ background: linear-gradient(120deg, rgba(74, 178, 255, 0.18), rgba(154, 123, 255, 0.16)); font-weight: 700; color: #e7f4ff; }}
        tbody tr:nth-child(even) td {{ background: rgba(10, 16, 34, 0.85); }}
        tbody tr:nth-child(odd) td {{ background: rgba(8, 13, 28, 0.82); }}
        .badge {{ display: inline-block; padding: 5px 10px; border-radius: 999px; font-weight: 800; font-size: 12px; border: 1px solid transparent; }}
        .risk-low {{ color: var(--green); background: var(--green-bg); }}
        .risk-medium {{ color: var(--orange); background: var(--orange-bg); }}
        .risk-high {{ color: var(--red); background: var(--red-bg); box-shadow: 0 0 18px rgba(255, 114, 143, 0.22); }}
        .port-chip {{ display: inline-block; border-radius: 999px; padding: 3px 9px; background: rgba(74, 178, 255, 0.14); border: 1px solid rgba(74, 178, 255, 0.4); color: #d7ecff; font-weight: 700; }}
        .state-pill {{ display: inline-block; border-radius: 999px; padding: 3px 8px; font-size: 11px; font-weight: 800; }}
        .state-open {{ background: rgba(73, 219, 159, 0.2); color: #8bf7cb; border: 1px solid rgba(73, 219, 159, 0.45); }}
        .state-closed {{ background: rgba(154, 123, 255, 0.2); color: #cfbcff; border: 1px solid rgba(154, 123, 255, 0.45); }}
        .risk-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; }}
        .risk-card {{ border: 1px solid rgba(107, 132, 201, 0.3); border-radius: 12px; padding: 12px; background: linear-gradient(155deg, rgba(13, 20, 40, 0.94), rgba(9, 14, 31, 0.98)); box-shadow: 0 8px 22px rgba(3, 9, 24, 0.45); }}
        .card-head {{ display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }}
        .card-head strong {{ font-size: 14px; color: #e8f1ff; }}
        .risk-card p {{ margin: 0; color: #cddcff; font-size: 13px; line-height: 1.45; }}
        ul {{ margin: 0; padding-left: 20px; }}
        li {{ margin: 8px 0; line-height: 1.45; color: #e8f2ff; }}
        .priority-1 {{ color: #ff9eb2; font-weight: 700; }}
        .priority-2 {{ color: #ffd18a; font-weight: 700; }}
        .priority-3 {{ color: #96f1ca; font-weight: 700; }}
        .score {{ color: var(--cyan); font-weight: 700; }}
        footer {{ color: var(--muted); font-size: 12px; text-align: center; margin-top: 18px; }}
        @media print {{
            body {{ background: var(--bg); }}
            .page {{ margin: 0; max-width: none; padding: 0; }}
            .panel {{ page-break-inside: avoid; }}
        }}
    </style>
</head>
<body>
    <main class='page'>
        <section class='panel header'>
            <div>
                <h1 class='title'>Rapport de Securite</h1>
                <p class='meta'><strong>IP analysee:</strong> {escape(ip)}</p>
                <p class='meta'><strong>Date du rapport:</strong> {escape(scan_date)}</p>
            </div>
            <span class='badge {risk_badge_class}'>Risque global: {risk_level}</span>
        </section>

        <section class='panel'>
            <h2>Executive Summary</h2>
            <p>{escape(summary)}</p>
            <p class='meta'>Score de risque calcule: <span class='score'>{risk_score}</span> | Niveau global: <span class='badge {risk_badge_class}'>{risk_level}</span></p>
        </section>

        <section class='panel'>
            <h2>Technical Analysis</h2>
            <table>
                <thead>
                    <tr><th>Port</th><th>Service</th><th>State</th><th>Description</th></tr>
                </thead>
                <tbody>
                    {''.join(rows_html)}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Security Risks</h2>
            <div class='risk-grid'>
                {''.join(cards)}
            </div>
            <div style='height: 14px;'></div>
            <table>
                <thead>
                    <tr><th>Service / Port</th><th>Risque identifie</th><th>Niveau</th></tr>
                </thead>
                <tbody>
                    {''.join(vulnerability_html)}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Recommendations</h2>
            <ul>
                <li><span class='priority-1'>Priorite 1</span> - {escape(recommendations[0].split(': ', 1)[1] if ': ' in recommendations[0] else recommendations[0])}</li>
                <li><span class='priority-2'>Priorite 2</span> - {escape(recommendations[1].split(': ', 1)[1] if ': ' in recommendations[1] else recommendations[1])}</li>
                <li><span class='priority-3'>Priorite 3</span> - {escape(recommendations[2].split(': ', 1)[1] if ': ' in recommendations[2] else recommendations[2])}</li>
            </ul>
        </section>

        <section class='panel'>
            <h2>Conclusion</h2>
            <p>Le niveau de risque visible pour cette cible est <strong>{risk_level}</strong>. Les actions de hardening et de reduction de surface d'attaque doivent etre appliquees avant toute extension de service.</p>
        </section>

        <footer>Generated by Pentest Dashboard</footer>
    </main>
</body>
</html>
"""


def build_modular_network_report_html(scan_result) -> str:
        """Build an HTML report for modular enterprise scan results (parsed JSON).

        Args:
                scan_result: ScanResult model instance with JSON in `result` field.

        Returns:
                HTML string
        """
        try:
                data = json.loads(scan_result.result or "{}")
        except Exception:
                data = {}

        modules = data.get("modules", {})
        timestamp = scan_result.date.strftime("%Y-%m-%d %H:%M:%S")
        target = data.get("target") or scan_result.ip

        # Aggregate hosts and services
        hosts = {}
        port_counts = {}
        category_counts = {}
        high_risk_assets = []

        for mod_name, mod in modules.items():
                for entry in mod.get("parsed_results", []) or []:
                        ip = entry.get("host_ip") or entry.get("ip") or entry.get("address")
                        if not ip:
                                continue
                        host = hosts.setdefault(ip, {"hostname": entry.get("hostname") or "", "services": [], "categories": set(), "risk": "LOW"})
                        # services: list of dicts or simple port numbers
                        for p in entry.get("open_ports", []) or []:
                                if isinstance(p, dict):
                                        port = p.get("port") or p.get("number")
                                        service = p.get("service") or ""
                                else:
                                        port = p
                                        service = ""
                                host["services"].append({"port": port, "service": service, "module": mod_name, "risk": entry.get("risk_level")})
                                key = str(port)
                                port_counts[key] = port_counts.get(key, 0) + 1

                        cat = (entry.get("category") or "unknown").lower()
                        host["categories"].add(cat)
                        category_counts[cat] = category_counts.get(cat, 0) + 1

                        level = (entry.get("risk_level") or "LOW").upper()
                        if level == "HIGH":
                                high_risk_assets.append({"ip": ip, "hostname": host.get("hostname"), "level": level, "services": host["services"]})

                        # update host risk
                        if host.get("risk") != "HIGH":
                                host["risk"] = level

        # Build HTML
        top_ports = sorted(port_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]

        def badge_for(level: str) -> str:
                cls = "risk-low"
                if (level or "").upper() == "HIGH":
                        cls = "risk-high"
                elif (level or "").upper() == "MEDIUM":
                        cls = "risk-medium"
                return f"<span class='badge {cls}'>{(level or '').upper()}</span>"

        host_rows = []
        for ip, info in sorted(hosts.items()):
                services_html = "".join(
                        f"<div><span class='port-chip'>{escape(str(s.get('port') or '-'))}</span> <strong>{escape(str(s.get('service') or '-'))}</strong> <small class='meta'>module:{escape(s.get('module') or '')}</small></div>"
                        for s in info.get("services", [])
                ) or "<em>Aucun service detecte</em>"
                host_rows.append(f"<tr><td>{escape(ip)}</td><td>{escape(info.get('hostname') or '')}</td><td>{', '.join(escape(c) for c in sorted(info.get('categories') or []))}</td><td>{services_html}</td><td>{badge_for(info.get('risk') or 'LOW')}</td></tr>")

        device_rows_html = "".join(host_rows) or "<tr><td colspan='5'>Aucune donnees decouvertes</td></tr>"

        top_ports_html = "".join(f"<tr><td>{escape(port)}</td><td>{count}</td></tr>" for port, count in top_ports) or "<tr><td colspan='2'>No ports</td></tr>"

        high_risk_html = "".join(
                f"<tr><td>{escape(r['ip'])}</td><td>{escape(r.get('hostname') or '')}</td><td>{badge_for(r['level'])}</td><td>{escape(', '.join(str(s.get('port')) for s in r.get('services')[:6]))}</td></tr>"
                for r in high_risk_assets
        ) or "<tr><td colspan='4'>No high risk assets detected</td></tr>"

        # Shadow IT: hosts with category unknown or web on non-standard ports
        shadow_rows = []
        for ip, info in hosts.items():
                cats = info.get('categories') or set()
                if 'unknown' in cats or any((s.get('service') or '').lower() in ('http','https') and str(s.get('port')) not in ('80','443') for s in info.get('services', [])):
                        shadow_rows.append(f"<tr><td>{escape(ip)}</td><td>{escape(info.get('hostname') or '')}</td><td>{', '.join(escape(c) for c in cats)}</td></tr>")
        shadow_html = ''.join(shadow_rows) or "<tr><td colspan='3'>No Shadow IT findings detected</td></tr>"

        recommendations = [
                "Prioriser le blocage/filtrage des ports critiques decouverts et restreindre l'acces d'administration.",
                "Mettre a jour et durcir les services exposes (DB, RDP, SMB).",
                "Segmenter le reseau pour limiter le mouvement lateral et activer la supervision continue (IDS/Logging).",
        ]

        html = f"""<!doctype html>
<html lang='fr'>
<head>
    <meta charset='utf-8'/>
    <meta name='viewport' content='width=device-width,initial-scale=1' />
    <title>Enterprise Network Recon Report - {escape(target)}</title>
    <style>
        body {{ background: #070b18; color: #e8f2ff; font-family: Arial, sans-serif; margin: 0; padding: 18px; }}
        .page {{ max-width: 980px; margin: 0 auto; }}
        .panel {{ background: linear-gradient(155deg, rgba(15,22,45,0.98), rgba(10,16,32,0.98)); border:1px solid rgba(107,132,201,0.24); padding:14px; border-radius:10px; margin-bottom:12px; }}
        h1,h2{{ margin:4px 0 8px 0; color:#f6f9ff; }}
        table{{ width:100%; border-collapse:collapse; font-size:12px; }}
        th,td{{ border:1px solid rgba(107,132,201,0.18); padding:8px; text-align:left; vertical-align:top; }}
        th{{ background: linear-gradient(120deg, rgba(74,178,255,0.12), rgba(154,123,255,0.12)); }}
        .badge {{ display:inline-block; padding:4px 8px; border-radius:999px; font-weight:700; }}
        .risk-high{{ background: rgba(255,114,143,0.14); color:#ff98ab; border:1px solid rgba(255,114,143,0.28); }}
        .risk-medium{{ background: rgba(244,180,85,0.12); color:#ffd18a; border:1px solid rgba(244,180,85,0.26); }}
        .risk-low{{ background: rgba(73,219,159,0.12); color:#9cf1c9; border:1px solid rgba(73,219,159,0.26); }}
        .port-chip{{ background: rgba(74,178,255,0.12); padding:2px 8px; border-radius:999px; font-weight:700; margin-right:6px; }}
        footer{{ color:#9db0d9; font-size:12px; text-align:center; margin-top:18px; }}
    </style>
</head>
<body>
    <main class='page'>
        <section class='panel'>
            <h1>Enterprise Network Recon Report</h1>
            <p><strong>Target:</strong> {escape(target)} &nbsp; <strong>Date:</strong> {escape(timestamp)}</p>
        </section>

        <section class='panel'>
            <h2>Executive Summary</h2>
            <p>Cette analyse synthetise les resultats du scan modulaire pour {escape(target)}. Hosts decouverts: {len(hosts)}. Assets haut risque: {len(high_risk_assets)}. Top ports observés: {', '.join(p for p,_ in top_ports[:5]) or 'N/A'}.</p>
        </section>

        <section class='panel'>
            <h2>Network Map Overview</h2>
            <table>
                <thead><tr><th>IP</th><th>Hostname</th><th>Categories</th><th>Services</th><th>Risk</th></tr></thead>
                <tbody>
                    {device_rows_html}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Exposed Services</h2>
            <table>
                <thead><tr><th>Port</th><th>Count</th></tr></thead>
                <tbody>
                    {top_ports_html}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Risky Assets</h2>
            <table>
                <thead><tr><th>IP</th><th>Hostname</th><th>Risk</th><th>Services(sample)</th></tr></thead>
                <tbody>
                    {high_risk_html}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Device Categories</h2>
            <table>
                <thead><tr><th>Category</th><th>Count</th></tr></thead>
                <tbody>
                    {''.join(f"<tr><td>{escape(k)}</td><td>{v}</td></tr>" for k,v in sorted(category_counts.items(), key=lambda it:-it[1])) or '<tr><td colspan="2">No categories</td></tr>'}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Shadow IT Findings</h2>
            <table>
                <thead><tr><th>IP</th><th>Hostname</th><th>Notes</th></tr></thead>
                <tbody>
                    {shadow_html}
                </tbody>
            </table>
        </section>

        <section class='panel'>
            <h2>Recommendations</h2>
            <ul>
                {''.join(f"<li>{escape(r)}</li>" for r in recommendations)}
            </ul>
        </section>

        <footer>Generated by Pentest Dashboard</footer>
    </main>
</body>
</html>
"""

        return html


def build_modular_network_report_pdf(scan_result) -> bytes:
        """Render the modular network HTML to PDF, using WeasyPrint when available.
        Falls back to a simple PDF-like bytes if not available.
        """
        html_content = build_modular_network_report_html(scan_result)
        try:
                from weasyprint import HTML

                return HTML(string=html_content).write_pdf()
        except Exception:
                # Minimal fallback: wrap the HTML content in a bare PDF stream using reportlab if available
                if REPORTLAB_AVAILABLE:
                        buffer = BytesIO()
                        doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=18 * mm, bottomMargin=14 * mm)
                        styles = getSampleStyleSheet()
                        story = [Paragraph("Enterprise Network Recon Report", styles["Title"]), Spacer(1, 6), Paragraph(f"Target: {escape(str(scan_result.ip))}", styles["Normal"]), Spacer(1, 6), Paragraph("Note: Full HTML rendering not available; install WeasyPrint for richer PDF.", styles["Normal"]) ]
                        doc.build(story)
                        return buffer.getvalue()

        # Absolute fallback to bytes of HTML if all PDF engines unavailable
        return html_content.encode("utf-8")
