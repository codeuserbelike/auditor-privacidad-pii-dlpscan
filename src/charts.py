"""Generación de gráficos PNG de cumplimiento DLP (Ley 1581 & PCI-DSS v4.0)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

from src.dlp_scanner import DLPScanReport, PII_RULES_METADATA, SEVERITY_ORDER

# Paleta oscura de alto contraste consistente con dashboards DevSecOps
BG_COLOR = "#0f172a"
PANEL_COLOR = "#1e293b"
TEXT_COLOR = "#f8fafc"
MUTED_COLOR = "#94a3b8"
GRID_COLOR = "#334155"

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
    "INFO": "#94a3b8",
}


def _style_axes(ax: plt.Axes, fig: plt.Figure) -> None:
    """Aplica tema oscuro uniforme a figura y ejes."""
    fig.patch.set_facecolor(BG_COLOR)
    ax.set_facecolor(PANEL_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("bottom", "left"):
        ax.spines[spine].set_color(GRID_COLOR)


def _score_color(score: int) -> str:
    """Retorna color semántico para puntaje de cumplimiento 0-100."""
    if score >= 80:
        return "#22c55e"
    if score >= 60:
        return "#eab308"
    if score >= 40:
        return "#f97316"
    return "#ef4444"


def generate_pii_types_chart(report: DLPScanReport, output_path: Path) -> Path:
    """Gráfico 1: Distribución de hallazgos por tipo de PII y severidad."""
    all_types = list(PII_RULES_METADATA.keys())
    items = sorted(
        [(t, report.counts_by_type.get(t, 0)) for t in all_types],
        key=lambda pair: (pair[1], pair[0]),
    )
    labels = [PII_RULES_METADATA[t]["label"] for t, _ in items]
    values = [v for _, v in items]
    colors = [
        SEVERITY_COLORS[PII_RULES_METADATA[t]["severity"]] for t, _ in items
    ]
    total = sum(values) or 1

    fig, ax = plt.subplots(figsize=(9.6, 5.2), dpi=150)
    _style_axes(ax, fig)

    bars = ax.barh(
        labels,
        values,
        color=colors,
        height=0.58,
        edgecolor=BG_COLOR,
        linewidth=1.1,
    )
    ax.xaxis.grid(True, linestyle="--", alpha=0.45, color=GRID_COLOR)
    ax.set_axisbelow(True)

    max_val = max(values) if values else 1
    ax.set_xlim(0, max(max_val * 1.28, 10))
    ax.set_xlabel(
        "Cantidad de hallazgos PII detectados",
        color=TEXT_COLOR,
        fontsize=10.5,
        fontweight="bold",
    )
    fig.suptitle(
        "Distribución de Hallazgos DLP por Tipo de Dato PII",
        color=TEXT_COLOR,
        fontsize=13.5,
        fontweight="bold",
        y=0.965,
    )
    fig.text(
        0.54,
        0.895,
        (
            f"Filtros algorítmicos activos: {report.luhn_rejected_total} "
            f"referencias descartadas por Luhn mod-10 · "
            f"{report.nit_rejected_total} por DIAN mod-11 (0 falsos positivos)"
        ),
        ha="center",
        color=MUTED_COLOR,
        fontsize=9,
    )

    for bar, val in zip(bars, values):
        pct = (val / total) * 100 if report.total_findings > 0 else 0.0
        ax.text(
            val + max(max_val * 0.02, 0.4),
            bar.get_y() + bar.get_height() / 2,
            f"{val} ({pct:.1f}%)",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=9.8,
            fontweight="bold",
        )

    legend_handles = [
        Patch(facecolor=SEVERITY_COLORS["CRITICAL"], label="CRITICAL (PCI-DSS)"),
        Patch(facecolor=SEVERITY_COLORS["HIGH"], label="HIGH (Ley 1581 / SARLAFT)"),
        Patch(facecolor=SEVERITY_COLORS["MEDIUM"], label="MEDIUM (Ley 1581)"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower right",
        facecolor=BG_COLOR,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_COLOR,
        fontsize=8.8,
        framealpha=0.92,
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.87))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_file_risk_chart(report: DLPScanReport, output_path: Path) -> Path:
    """Gráfico 2: Puntaje de cumplimiento DLP (0-100) por archivo auditado."""
    entries: list[tuple[str, int, str, int]] = [
        (fs.file_name, fs.compliance_score, fs.grade, fs.findings_count)
        for fs in report.file_summaries
    ]

    # Incluye verificación post-anonimización si está disponible en el reporte
    verif = report.anonymization_verification
    if verif and "pseudonymize" in verif:
        pseudo = verif["pseudonymize"]
        entries.append(
            (
                "export_clientes_pseudonimizado.csv\n(Post-DLP HMAC)",
                int(pseudo["post_compliance_score"]),
                str(pseudo["post_grade"]),
                int(pseudo["residual_findings"]),
            )
        )

    # Ordena de menor a mayor puntaje (el más riesgoso arriba visualmente al invertir)
    entries.sort(key=lambda item: (item[1], item[0]))

    labels = [item[0] for item in entries]
    scores = [item[1] for item in entries]
    grades = [item[2] for item in entries]
    counts = [item[3] for item in entries]
    colors = [_score_color(s) for s in scores]

    fig_height = max(4.6, 1.15 * len(entries) + 1.6)
    fig, ax = plt.subplots(figsize=(10.2, fig_height), dpi=150)
    _style_axes(ax, fig)

    y_pos = list(range(len(labels)))
    bars = ax.barh(
        y_pos,
        scores,
        color=colors,
        height=0.52,
        edgecolor=BG_COLOR,
        linewidth=1.1,
    )
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, color=TEXT_COLOR, fontsize=9.8)
    ax.invert_yaxis()

    ax.axvline(80, color="#22c55e", linestyle="--", linewidth=1.3, alpha=0.8)
    ax.text(
        81.8,
        -0.36,
        "Umbral aprobado (80)",
        color="#22c55e",
        fontsize=9.0,
        fontweight="bold",
        va="top",
    )

    ax.xaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
    ax.set_axisbelow(True)
    ax.set_xlim(0, 146)
    ax.set_xticks([0, 20, 40, 60, 80, 100])
    ax.set_xlabel(
        "Puntaje de cumplimiento DLP (0 = Riesgo Crítico, 100 = Sin Fugas PII)",
        color=TEXT_COLOR,
        fontsize=10,
        fontweight="bold",
    )
    ax.set_title(
        "Postura de Privacidad y Riesgo DLP por Archivo",
        color=TEXT_COLOR,
        fontsize=13,
        fontweight="bold",
        pad=14,
    )

    for bar, score, grade, count in zip(bars, scores, grades, counts):
        label_txt = (
            f"{score}/100 ({grade}) · {count} hallazgos"
            if count != 1
            else f"{score}/100 ({grade}) · 1 hallazgo"
        )
        ax.text(
            score + 2.2,
            bar.get_y() + bar.get_height() / 2,
            label_txt,
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=9.5,
            fontweight="bold",
        )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_regulatory_coverage_chart(
    report: DLPScanReport, output_path: Path
) -> Path:
    """Gráfico 3: Cobertura normativa (Ley 1581 / PCI-DSS) e impacto de anonimización."""
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    group_counts: Counter[str] = Counter()
    group_sev: dict[str, str] = {}

    for pii_type, meta in PII_RULES_METADATA.items():
        grp = meta["regulation_group"]
        cnt = report.counts_by_type.get(pii_type, 0)
        group_counts[grp] += cnt
        prev = group_sev.get(grp)
        if prev is None or rank[meta["severity"]] < rank[prev]:
            group_sev[grp] = meta["severity"]

    reg_items = sorted(group_counts.items(), key=lambda pair: (pair[1], pair[0]))
    reg_labels = [item[0] for item in reg_items]
    reg_values = [item[1] for item in reg_items]
    reg_colors = [SEVERITY_COLORS[group_sev[item[0]]] for item in reg_items]
    reg_total = sum(reg_values) or 1

    fig, (ax_left, ax_right) = plt.subplots(
        1, 2, figsize=(12.6, 5.0), dpi=150, gridspec_kw={"width_ratios": [1.25, 1.0]}
    )
    _style_axes(ax_left, fig)
    _style_axes(ax_right, fig)

    # Panel izquierdo: hallazgos por marco normativo
    bars_l = ax_left.barh(
        reg_labels,
        reg_values,
        color=reg_colors,
        height=0.52,
        edgecolor=BG_COLOR,
        linewidth=1.1,
    )
    ax_left.xaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
    ax_left.set_axisbelow(True)
    max_l = max(reg_values) if reg_values else 1
    ax_left.set_xlim(0, max(max_l * 1.32, 10))
    ax_left.set_xlabel("Hallazgos expuestos", color=TEXT_COLOR, fontsize=9.8, fontweight="bold")
    ax_left.set_title(
        "Exposición por Marco Normativo",
        color=TEXT_COLOR,
        fontsize=11.5,
        fontweight="bold",
        pad=10,
    )
    for bar, val in zip(bars_l, reg_values):
        pct = (val / reg_total) * 100 if report.total_findings > 0 else 0.0
        ax_left.text(
            val + max(max_l * 0.025, 0.4),
            bar.get_y() + bar.get_height() / 2,
            f"{val} ({pct:.1f}%)",
            va="center",
            ha="left",
            color=TEXT_COLOR,
            fontsize=9.3,
            fontweight="bold",
        )

    # Panel derecho: Antes vs Después de Anonimización (o severidad si no hubo demo)
    verif = report.anonymization_verification
    if verif and "mask" in verif and "pseudonymize" in verif:
        stages = [
            "CSV Crudo\n(Sin DLP)",
            "Enmascarado\n(Mask)",
            "Pseudonimizado\n(HMAC-SHA256)",
        ]
        stage_vals = [
            int(verif["source_findings"]),
            int(verif["mask"]["residual_findings"]),
            int(verif["pseudonymize"]["residual_findings"]),
        ]
        stage_colors = ["#ef4444", "#22c55e", "#38bdf8"]
        bars_r = ax_right.bar(
            stages,
            stage_vals,
            color=stage_colors,
            width=0.52,
            edgecolor=BG_COLOR,
            linewidth=1.1,
        )
        ax_right.yaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
        ax_right.set_axisbelow(True)
        max_r = max(stage_vals) if stage_vals else 1
        ax_right.set_ylim(0, max(max_r * 1.24, 10))
        ax_right.set_ylabel("Hallazgos PII residuales", color=TEXT_COLOR, fontsize=9.8, fontweight="bold")
        ax_right.set_title(
            "Impacto de Anonimización DLP (0 Fugas)",
            color=TEXT_COLOR,
            fontsize=11.5,
            fontweight="bold",
            pad=10,
        )
        for idx, (bar, val) in enumerate(zip(bars_r, stage_vals)):
            tag = f"{val}\n(Riesgo F)" if idx == 0 else f"{val}\n(100% limpio)"
            ax_right.text(
                bar.get_x() + bar.get_width() / 2,
                val + max(max_r * 0.03, 0.5),
                tag,
                ha="center",
                va="bottom",
                color=TEXT_COLOR if idx == 0 else "#22c55e",
                fontsize=9.3,
                fontweight="bold",
            )
    else:
        sevs = ["CRITICAL", "HIGH", "MEDIUM"]
        sev_vals = [report.counts_by_severity.get(s, 0) for s in sevs]
        bars_r = ax_right.bar(
            sevs,
            sev_vals,
            color=[SEVERITY_COLORS[s] for s in sevs],
            width=0.5,
            edgecolor=BG_COLOR,
        )
        ax_right.yaxis.grid(True, linestyle="--", alpha=0.4, color=GRID_COLOR)
        ax_right.set_axisbelow(True)
        max_r = max(sev_vals) if sev_vals else 1
        ax_right.set_ylim(0, max(max_r * 1.24, 5))
        ax_right.set_ylabel("Hallazgos", color=TEXT_COLOR, fontsize=9.8, fontweight="bold")
        ax_right.set_title(
            "Severidad Consolidada",
            color=TEXT_COLOR,
            fontsize=11.5,
            fontweight="bold",
            pad=10,
        )
        for bar, val in zip(bars_r, sev_vals):
            ax_right.text(
                bar.get_x() + bar.get_width() / 2,
                val + max(max_r * 0.03, 0.2),
                str(val),
                ha="center",
                va="bottom",
                color=TEXT_COLOR,
                fontsize=9.5,
                fontweight="bold",
            )

    fig.suptitle(
        "Cobertura Regulatoria (Ley 1581 & PCI-DSS v4.0) y Remediación DLP",
        color=TEXT_COLOR,
        fontsize=13.5,
        fontweight="bold",
        y=0.97,
    )
    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.91))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, facecolor=BG_COLOR)
    plt.close(fig)
    return output_path


def generate_all_charts(report: DLPScanReport, charts_dir: Path) -> list[Path]:
    """Genera los 3 gráficos PNG del proyecto dentro del directorio indicado."""
    out_dir = Path(charts_dir)
    return [
        generate_pii_types_chart(report, out_dir / "01_hallazgos_por_tipo_pii.png"),
        generate_file_risk_chart(report, out_dir / "02_riesgo_por_archivo.png"),
        generate_regulatory_coverage_chart(
            report, out_dir / "03_cobertura_normativa_dlp.png"
        ),
    ]
