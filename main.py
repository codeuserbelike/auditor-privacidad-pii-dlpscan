"""CLI principal del Auditor de Privacidad PII y DLP (Ley 1581 & PCI-DSS v4.0).

Uso rápido:
    python main.py
    python main.py --scan-dir samples --fail-on-critical
    python main.py --anonymize samples/export_clientes_raw.csv --mode pseudonymize
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from src.anonymizer import anonymize_file, generate_ephemeral_key
from src.charts import generate_all_charts
from src.dlp_scanner import (
    DLPScanReport,
    export_report_json,
    scan_file,
    scan_path,
)
from src.html_report import write_html_report


def build_parser() -> argparse.ArgumentParser:
    """Construye el analizador de argumentos CLI."""
    parser = argparse.ArgumentParser(
        description=(
            "Auditor DLP de PII Colombiano y Anonimizador "
            "(Ley 1581 de 2012 & PCI-DSS v4.0)"
        )
    )
    parser.add_argument(
        "--scan-dir",
        type=Path,
        default=Path("samples"),
        help="Archivo o directorio a escanear en busca de PII (por defecto: samples).",
    )
    parser.add_argument(
        "--anonymize",
        type=Path,
        default=None,
        help="Archivo específico a anonimizar/seudonimizar y verificar (0 fugas).",
    )
    parser.add_argument(
        "--mode",
        choices=("mask", "pseudonymize"),
        default="pseudonymize",
        help="Modo de transformación para --anonymize (por defecto: pseudonymize).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Ruta de salida para --anonymize (por defecto: output/<nombre>_<modo><ext>).",
    )
    parser.add_argument(
        "--report-json",
        type=Path,
        default=Path("reports/resumen_dlp.json"),
        help="Ruta del resumen JSON exportado (por defecto: reports/resumen_dlp.json).",
    )
    parser.add_argument(
        "--report-html",
        type=Path,
        default=Path("output/reporte_dlp_pii.html"),
        help="Ruta del reporte HTML en modo oscuro (por defecto: output/reporte_dlp_pii.html).",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=Path("docs/img"),
        help="Directorio donde guardar los 3 gráficos PNG (por defecto: docs/img).",
    )
    parser.add_argument(
        "--no-charts",
        action="store_true",
        help="Omite la generación de gráficos PNG.",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Devuelve código de salida 1 si se detectan hallazgos CRITICAL (CI Gate).",
    )
    return parser


def _run_anonymization_demo(source_csv: Path, output_dir: Path) -> dict[str, Any]:
    """Ejecuta ambos modos DLP sobre un CSV crudo y verifica 0 fugas residuales."""
    source_summary, _ = scan_file(source_csv)

    masked_path = output_dir / "export_clientes_enmascarado.csv"
    pseudo_path = output_dir / "export_clientes_pseudonimizado.csv"

    mask_stats = anonymize_file(source_csv, masked_path, mode="mask")
    mask_verify, _ = scan_file(masked_path)

    ephemeral_key = generate_ephemeral_key()
    pseudo_stats = anonymize_file(
        source_csv,
        pseudo_path,
        mode="pseudonymize",
        hmac_key=ephemeral_key,
    )
    pseudo_verify, _ = scan_file(pseudo_path)

    return {
        "source_file": source_csv.name,
        "source_findings": source_summary.findings_count,
        "source_score": source_summary.compliance_score,
        "mask": {
            "output_file": masked_path.as_posix(),
            "transformations": mask_stats.total_transformations,
            "residual_findings": mask_verify.findings_count,
            "post_compliance_score": mask_verify.compliance_score,
            "post_grade": mask_verify.grade,
        },
        "pseudonymize": {
            "output_file": pseudo_path.as_posix(),
            "transformations": pseudo_stats.total_transformations,
            "residual_findings": pseudo_verify.findings_count,
            "post_compliance_score": pseudo_verify.compliance_score,
            "post_grade": pseudo_verify.grade,
        },
    }


def _print_scan_summary(report: DLPScanReport) -> None:
    """Imprime un resumen ejecutivo seguro en consola (sin PII en texto claro)."""
    print("=" * 72)
    print(" AUDITOR DE PRIVACIDAD PII & DLP (Ley 1581 de 2012 & PCI-DSS v4.0)")
    print("=" * 72)
    print(f"Objetivo escaneado       : {report.target_path}")
    print(f"Archivos analizados      : {report.files_scanned}")
    print(f"Hallazgos PII totales    : {report.total_findings}")
    print(
        f"Puntaje global DLP       : {report.global_score}/100 "
        f"(Calificación {report.global_grade})"
    )
    print(
        f"Filtros algorítmicos     : {report.luhn_rejected_total} descartados "
        f"Luhn mod-10 | {report.nit_rejected_total} descartados DIAN mod-11"
    )
    print("-" * 72)
    for fs in report.file_summaries:
        print(
            f"  - {fs.file_name:<32} | {fs.findings_count:>4} hallazgos "
            f"| Críticos: {fs.critical_count:>3} | Score: {fs.compliance_score:>3}/100 ({fs.grade})"
        )

    if report.anonymization_verification:
        v = report.anonymization_verification
        print("-" * 72)
        print("Verificación Post-Anonimización (Re-escaneo DLP automático):")
        print(
            f"  - Modo mask         -> {v['mask']['transformations']} transformaciones "
            f"| PII residual: {v['mask']['residual_findings']} "
            f"| Score: {v['mask']['post_compliance_score']}/100 ({v['mask']['post_grade']})"
        )
        print(
            f"  - Modo pseudonymize -> {v['pseudonymize']['transformations']} transformaciones "
            f"| PII residual: {v['pseudonymize']['residual_findings']} "
            f"| Score: {v['pseudonymize']['post_compliance_score']}/100 ({v['pseudonymize']['post_grade']})"
        )
    print("=" * 72)


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada principal de la CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # Modo dedicado de anonimización de un archivo puntual
    if args.anonymize is not None:
        src_file: Path = args.anonymize
        out_file = args.output or (
            Path("output") / f"{src_file.stem}_{args.mode}{src_file.suffix}"
        )
        hmac_key = generate_ephemeral_key() if args.mode == "pseudonymize" else None
        stats = anonymize_file(src_file, out_file, mode=args.mode, hmac_key=hmac_key)
        post_summary, _ = scan_file(out_file)

        print(f"Archivo anonimizado ({args.mode}): {out_file}")
        print(f"Transformaciones aplicadas: {stats.total_transformations}")
        print(
            f"Verificación DLP post-proceso: {post_summary.findings_count} hallazgos "
            f"| Score: {post_summary.compliance_score}/100 ({post_summary.grade})"
        )
        if args.fail_on_critical and post_summary.critical_count > 0:
            return 1
        return 0

    # Escaneo completo DLP
    report = scan_path(args.scan_dir)

    # Demo automática de anonimización + verificación 0-fugas sobre dataset crudo
    raw_demo = Path(args.scan_dir) / "export_clientes_raw.csv"
    if Path(args.scan_dir).is_dir() and raw_demo.exists():
        report.anonymization_verification = _run_anonymization_demo(
            raw_demo, Path("output")
        )

    export_report_json(report, args.report_json)
    write_html_report(report, args.report_html)
    if not args.no_charts:
        generate_all_charts(report, args.charts_dir)

    _print_scan_summary(report)
    print(f"Reporte JSON : {args.report_json}")
    print(f"Reporte HTML : {args.report_html}")
    if not args.no_charts:
        print(f"Gráficos PNG : {args.charts_dir}")

    if args.fail_on_critical and report.critical_count > 0:
        print(
            f"[CI GATE FALLIDO] Se detectaron {report.critical_count} hallazgos "
            "CRITICAL (PCI-DSS PAN)."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
