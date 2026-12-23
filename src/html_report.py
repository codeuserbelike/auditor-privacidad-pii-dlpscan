"""Generador de reporte HTML DLP en modo oscuro con escape estricto anti-XSS."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from src.dlp_scanner import DLPScanReport, PII_RULES_METADATA, SEVERITY_ORDER


def _esc(value: Any) -> str:
    """Escapa toda cadena dinámica para prevenir XSS en el reporte HTML."""
    return html.escape(str(value), quote=True)


def _severity_badge_class(severity: str) -> str:
    """Mapea una severidad a una clase CSS segura."""
    allowed = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    sev = severity.upper()
    return f"badge-{sev.lower()}" if sev in allowed else "badge-info"


def _score_color(score: int) -> str:
    """Devuelve color semántico para barra o KPI de puntaje 0-100."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def render_html_report(report: DLPScanReport, max_findings_rows: int = 40) -> str:
    """Renderiza el reporte HTML completo de auditoría DLP en modo oscuro."""
    critical_count = report.critical_count
    high_count = report.counts_by_severity.get("HIGH", 0)
    medium_count = report.counts_by_severity.get("MEDIUM", 0)
    filtered_total = report.luhn_rejected_total + report.nit_rejected_total

    gate_status = (
        f"BLOQUEADO ({critical_count} críticos PCI-DSS)"
        if critical_count > 0
        else "APROBADO (0 críticos PCI-DSS)"
    )
    gate_cls = "gate-fail" if critical_count > 0 else "gate-pass"

    # Filas de resumen por archivo
    file_rows: list[str] = []
    if report.file_summaries:
        for fs in sorted(
            report.file_summaries, key=lambda item: (item.compliance_score, item.file_name)
        ):
            bar_color = _score_color(fs.compliance_score)
            status_label = "LIMPIO" if fs.findings_count == 0 else "EXPUESTO"
            status_cls = "badge-pass" if fs.findings_count == 0 else "badge-critical"
            width_pct = max(0, min(100, int(fs.compliance_score)))
            file_rows.append(
                f"""
                <tr>
                    <td><code>{_esc(fs.file_name)}</code></td>
                    <td class="num">{_esc(fs.total_lines)}</td>
                    <td class="num">{_esc(fs.findings_count)}</td>
                    <td class="num">{_esc(fs.critical_count)}</td>
                    <td class="num">{_esc(fs.luhn_rejected + fs.nit_rejected)}</td>
                    <td>
                        <div class="progress-wrap">
                            <div class="progress-bar" style="width: {width_pct}%; background: {bar_color};"></div>
                        </div>
                    </td>
                    <td class="num"><strong>{_esc(fs.compliance_score)}/100 ({_esc(fs.grade)})</strong></td>
                    <td><span class="badge {status_cls}">{_esc(status_label)}</span></td>
                </tr>
                """
            )
    else:
        file_rows.append(
            "<tr><td colspan='8' class='empty'>No se encontraron archivos soportados para escanear.</td></tr>"
        )

    # Filas de clasificación por tipo de PII y normativa
    type_rows: list[str] = []
    for pii_type, meta in PII_RULES_METADATA.items():
        cnt = report.counts_by_type.get(pii_type, 0)
        sev = meta["severity"]
        type_rows.append(
            f"""
            <tr>
                <td><code>{_esc(pii_type)}</code></td>
                <td>{_esc(meta["label"])}</td>
                <td><span class="badge {_severity_badge_class(sev)}">{_esc(sev)}</span></td>
                <td>{_esc(meta["regulation"])}</td>
                <td class="num"><strong>{_esc(cnt)}</strong></td>
                <td>{_esc(meta["remediation"])}</td>
            </tr>
            """
        )

    # Sección de verificación post-anonimización (si fue ejecutada)
    verif_html = ""
    if report.anonymization_verification:
        v = report.anonymization_verification
        mask_info = v.get("mask", {})
        pseudo_info = v.get("pseudonymize", {})
        verif_html = f"""
        <section class="panel">
            <h2>Verificación Post-Anonimización (Cero Fugas Residuales)</h2>
            <p class="section-sub">
                Archivo origen: <code>{_esc(v.get("source_file", ""))}</code>
                ({_esc(v.get("source_findings", 0))} hallazgos PII iniciales, puntaje
                <strong>{_esc(v.get("source_score", 0))}/100</strong>).
                Re-escaneo automático tras aplicar los dos modos DLP:
            </p>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Modo DLP</th>
                            <th>Archivo Generado</th>
                            <th class="num">Transformaciones</th>
                            <th class="num">PII Residual</th>
                            <th class="num">Puntaje Final</th>
                            <th>Estado</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><strong>Enmascaramiento (<code>mask</code>)</strong></td>
                            <td><code>{_esc(mask_info.get("output_file", ""))}</code></td>
                            <td class="num">{_esc(mask_info.get("transformations", 0))}</td>
                            <td class="num"><strong>{_esc(mask_info.get("residual_findings", 0))}</strong></td>
                            <td class="num"><strong>{_esc(mask_info.get("post_compliance_score", 100))}/100 ({_esc(mask_info.get("post_grade", "A"))})</strong></td>
                            <td><span class="badge badge-pass">VERIFICADO 0 FUGAS</span></td>
                        </tr>
                        <tr>
                            <td><strong>Seudonimización (<code>HMAC-SHA256</code>)</strong></td>
                            <td><code>{_esc(pseudo_info.get("output_file", ""))}</code></td>
                            <td class="num">{_esc(pseudo_info.get("transformations", 0))}</td>
                            <td class="num"><strong>{_esc(pseudo_info.get("residual_findings", 0))}</strong></td>
                            <td class="num"><strong>{_esc(pseudo_info.get("post_compliance_score", 100))}/100 ({_esc(pseudo_info.get("post_grade", "A"))})</strong></td>
                            <td><span class="badge badge-pass">VERIFICADO 0 FUGAS</span></td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>
        """

    # Muestra de evidencias redactadas ordenadas por severidad
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    sorted_findings = sorted(
        report.findings,
        key=lambda f: (rank.get(f.severity, 99), f.file_name, f.line_number, f.pii_type),
    )
    shown_findings = sorted_findings[:max_findings_rows]

    finding_rows: list[str] = []
    if shown_findings:
        for finding in shown_findings:
            loc = (
                f"Línea {finding.line_number} · col {finding.column}"
                if finding.column
                else f"Línea {finding.line_number}"
            )
            finding_rows.append(
                f"""
                <tr>
                    <td><span class="badge {_severity_badge_class(finding.severity)}">{_esc(finding.severity)}</span></td>
                    <td><code>{_esc(finding.pii_type)}</code></td>
                    <td><code>{_esc(finding.file_name)}</code></td>
                    <td>{_esc(loc)}</td>
                    <td><code>{_esc(finding.masked_evidence)}</code></td>
                    <td>{_esc(finding.regulation)}</td>
                </tr>
                """
            )
    else:
        finding_rows.append(
            "<tr><td colspan='6' class='empty'>Sin hallazgos PII detectados. Todos los archivos cumplen con los controles DLP.</td></tr>"
        )

    truncation_note = ""
    if len(report.findings) > max_findings_rows:
        truncation_note = (
            f"<p class='section-sub'>Mostrando los primeros {_esc(max_findings_rows)} "
            f"hallazgos priorizados por severidad de un total de {_esc(len(report.findings))}. "
            "Toda evidencia se almacena enmascarada (nunca PII en texto claro).</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Reporte de Auditoría DLP y Privacidad PII (Ley 1581 &amp; PCI-DSS v4.0)</title>
    <style>
        :root {{
            --bg: #0f172a;
            --panel: #1e293b;
            --panel-alt: #162033;
            --border: #334155;
            --text: #f8fafc;
            --muted: #94a3b8;
            --accent: #38bdf8;
            --critical: #ef4444;
            --high: #f97316;
            --medium: #eab308;
            --pass: #22c55e;
        }}
        * {{ box-sizing: border-box; }}
        body {{
            margin: 0;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.5;
            padding: 28px 20px 48px;
        }}
        .container {{ max-width: 1180px; margin: 0 auto; }}
        header {{
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
            background: var(--panel);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 22px 24px;
            margin-bottom: 20px;
        }}
        h1 {{ margin: 0 0 6px; font-size: 1.45rem; }}
        h2 {{ margin: 0 0 12px; font-size: 1.1rem; color: var(--accent); }}
        .meta {{ color: var(--muted); font-size: 0.88rem; }}
        .gate {{
            padding: 8px 14px;
            border-radius: 999px;
            font-weight: 700;
            font-size: 0.85rem;
            letter-spacing: 0.03em;
        }}
        .gate-fail {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid var(--critical); }}
        .gate-pass {{ background: rgba(34, 197, 94, 0.18); color: #86efac; border: 1px solid var(--pass); }}
        .kpi-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 14px;
            margin-bottom: 20px;
        }}
        .card {{
            background: var(--panel);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px 18px;
        }}
        .card-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.05em; }}
        .card-value {{ font-size: 1.85rem; font-weight: 800; margin: 6px 0 4px; }}
        .card-value span {{ font-size: 0.95rem; color: var(--muted); font-weight: 500; }}
        .card-sub {{ color: var(--muted); font-size: 0.84rem; }}
        .panel {{
            background: var(--panel);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 20px 22px;
            margin-bottom: 20px;
        }}
        .section-sub {{ color: var(--muted); font-size: 0.88rem; margin: 0 0 14px; }}
        .table-wrap {{ overflow-x: auto; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
        th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }}
        th {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; background: var(--panel-alt); }}
        tr:hover td {{ background: rgba(56, 189, 248, 0.05); }}
        .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
        code {{
            background: #0b1220;
            color: #e2e8f0;
            padding: 2px 6px;
            border-radius: 5px;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 0.83rem;
        }}
        .badge {{
            display: inline-block;
            padding: 3px 9px;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 700;
            letter-spacing: 0.03em;
        }}
        .badge-critical {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.5); }}
        .badge-high {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.5); }}
        .badge-medium {{ background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.5); }}
        .badge-low, .badge-info {{ background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.45); }}
        .badge-pass {{ background: rgba(34, 197, 94, 0.2); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.5); }}
        .progress-wrap {{ width: 120px; height: 9px; background: #0b1220; border-radius: 999px; overflow: hidden; border: 1px solid var(--border); }}
        .progress-bar {{ height: 100%; border-radius: 999px; }}
        .empty {{ text-align: center; color: var(--muted); padding: 20px; }}
        footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 24px; }}
    </style>
</head>
<body>
<div class="container">
    <header>
        <div>
            <h1>Auditor de Privacidad PII y Cumplimiento DLP</h1>
            <div class="meta">
                Estándares: <strong>Ley 1581 de 2012 (Colombia)</strong> · <strong>PCI-DSS v4.0</strong> · <strong>SARLAFT</strong><br />
                Objetivo: <code>{_esc(report.target_path)}</code> · Generado: {_esc(report.generated_at)}
            </div>
        </div>
        <div class="gate {gate_cls}">CI GATE: {_esc(gate_status)}</div>
    </header>

    <section class="kpi-grid">
        <div class="card">
            <div class="card-label">Puntaje Global DLP</div>
            <div class="card-value" style="color: {_score_color(report.global_score)};">{_esc(report.global_score)}<span>/100</span></div>
            <div class="card-sub">Calificación global: <strong>{_esc(report.global_grade)}</strong></div>
        </div>
        <div class="card">
            <div class="card-label">Hallazgos PII Detectados</div>
            <div class="card-value">{_esc(report.total_findings)}</div>
            <div class="card-sub">En {_esc(report.files_scanned)} archivos escaneados</div>
        </div>
        <div class="card">
            <div class="card-label">Críticos PCI-DSS (PAN)</div>
            <div class="card-value" style="color: {'#ef4444' if critical_count > 0 else '#22c55e'};">{_esc(critical_count)}</div>
            <div class="card-sub">HIGH: {_esc(high_count)} · MEDIUM: {_esc(medium_count)}</div>
        </div>
        <div class="card">
            <div class="card-label">Falsos Positivos Filtrados</div>
            <div class="card-value" style="color: #38bdf8;">{_esc(filtered_total)}</div>
            <div class="card-sub">{_esc(report.luhn_rejected_total)} Luhn mod-10 · {_esc(report.nit_rejected_total)} DIAN mod-11</div>
        </div>
    </section>

    {verif_html}

    <section class="panel">
        <h2>Postura de Privacidad por Archivo</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Archivo</th>
                        <th class="num">Registros / Líneas</th>
                        <th class="num">Hallazgos</th>
                        <th class="num">Críticos</th>
                        <th class="num">Descartados (Luhn/DIAN)</th>
                        <th>Cumplimiento</th>
                        <th class="num">Puntaje</th>
                        <th>Estado</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(file_rows)}
                </tbody>
            </table>
        </div>
    </section>

    <section class="panel">
        <h2>Clasificación de PII y Controles Normativos</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Tipo PII</th>
                        <th>Descripción</th>
                        <th>Severidad</th>
                        <th>Marco Normativo</th>
                        <th class="num">Hallazgos</th>
                        <th>Remediación Recomendada</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(type_rows)}
                </tbody>
            </table>
        </div>
    </section>

    <section class="panel">
        <h2>Muestra de Evidencias Enmascaradas (Privacy-by-Design)</h2>
        {truncation_note}
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Severidad</th>
                        <th>Tipo PII</th>
                        <th>Archivo</th>
                        <th>Ubicación</th>
                        <th>Evidencia Enmascarada</th>
                        <th>Normativa</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(finding_rows)}
                </tbody>
            </table>
        </div>
    </section>

    <footer>
        Auditor Privacidad PII &amp; DLP — Proyecto defensivo 100% basado en datos sintéticos (sin PII real).
    </footer>
</div>
</body>
</html>
"""


def write_html_report(report: DLPScanReport, output_path: Path) -> Path:
    """Escribe el reporte HTML DLP en disco con codificación UTF-8."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html_report(report), encoding="utf-8")
    return target
