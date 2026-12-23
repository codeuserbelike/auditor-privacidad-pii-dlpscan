"""Pruebas unitarias del Auditor de Privacidad PII & DLP (Ley 1581 & PCI-DSS)."""

from __future__ import annotations

from pathlib import Path

from main import main
from src.anonymizer import (
    anonymize_file,
    generate_ephemeral_key,
    pseudonymize_value,
)
from src.dlp_scanner import (
    DLPScanReport,
    FileScanSummary,
    PIIFinding,
    scan_file,
    scan_path,
)
from src.html_report import render_html_report
from src.validators import (
    compute_dian_nit_dv,
    compute_luhn_check_digit,
    is_valid_colombian_nit,
    is_valid_luhn,
)


def _make_luhn_pan(prefix15: str) -> str:
    """Construye un PAN sintético de 16 dígitos válido bajo Luhn."""
    return prefix15 + compute_luhn_check_digit(prefix15)


def test_luhn_validator_accepts_test_pans_and_rejects_non_luhn_ids() -> None:
    """1. Luhn acepta PANs de prueba válidos y rechaza referencias de 16 dígitos."""
    valid_visa = _make_luhn_pan("453201550000012")
    valid_mc = _make_luhn_pan("550000550000099")
    valid_amex = "37828255000001" + compute_luhn_check_digit("37828255000001")

    assert is_valid_luhn(valid_visa) is True
    assert is_valid_luhn(
        f"{valid_visa[:4]}-{valid_visa[4:8]}-{valid_visa[8:12]}-{valid_visa[12:]}"
    ) is True
    assert is_valid_luhn(valid_mc) is True
    assert is_valid_luhn(valid_amex) is True

    # Referencia de orden de 16 dígitos que falla Luhn (evita falsos positivos)
    bad_last = str((int(valid_visa[-1]) + 3) % 10)
    non_luhn_order_id = valid_visa[:-1] + bad_last
    assert is_valid_luhn(non_luhn_order_id) is False
    assert is_valid_luhn("0000000000000000") is False
    assert is_valid_luhn("ABC1234567890123") is False


def test_dian_nit_mod11_check_digit_and_validation() -> None:
    """2. DIAN NIT mod-11 calcula el DV exacto en NITs conocidos y rechaza DV erróneo."""
    # Casos oficiales verificables con algoritmo DIAN (pesos primos mod-11)
    assert compute_dian_nit_dv("800197268") == 4  # DIAN: 800.197.268-4
    assert compute_dian_nit_dv("890903938") == 8  # Entidad bancaria pública: 890.903.938-8
    assert compute_dian_nit_dv("860002964") == 4  # Entidad bancaria pública: 860.002.964-4

    assert is_valid_colombian_nit("800.197.268-4") is True
    assert is_valid_colombian_nit("800197268-4") is True
    assert is_valid_colombian_nit("890.903.938-8") is True

    # NIT sintético válido vs con dígito verificador incorrecto
    synth_dv = compute_dian_nit_dv("900550123")
    assert is_valid_colombian_nit(f"900.550.123-{synth_dv}") is True
    wrong_dv = (synth_dv + 1) % 10
    assert is_valid_colombian_nit(f"900.550.123-{wrong_dv}") is False
    assert is_valid_colombian_nit("800.197.268-5") is False
    assert is_valid_colombian_nit("NIT-INVALIDO") is False


def test_dlp_scanner_detects_all_six_pii_types_with_masked_evidence(
    tmp_path: Path,
) -> None:
    """3. El escáner DLP detecta los 6 tipos PII y siempre enmascara la evidencia."""
    pan_raw = _make_luhn_pan("453201550000077")
    pan_fmt = f"{pan_raw[:4]}-{pan_raw[4:8]}-{pan_raw[8:12]}-{pan_raw[12:]}"
    non_luhn = pan_raw[:-1] + str((int(pan_raw[-1]) + 2) % 10)

    nit_base = "900550321"
    nit_dv = compute_dian_nit_dv(nit_base)
    nit_raw = f"{nit_base}-{nit_dv}"
    nit_bad = f"{nit_base}-{(nit_dv + 1) % 10}"

    sample_log = tmp_path / "caso_sintetico.log"
    sample_log.write_text(
        "\n".join(
            [
                f"Tarjeta de prueba {pan_fmt} y referencia de orden ORD-{non_luhn}",
                f"NIT empresa {nit_raw} y codigo interno {nit_bad}",
                "Identidad cliente CC 1000550999",
                "Correo contacto ana.pruebas@ejemplo.example",
                "Telefono registrado +57 300 555 8899",
                "Cuenta de ahorros 99010558899",
            ]
        ),
        encoding="utf-8",
    )

    summary, findings = scan_file(sample_log)
    detected_types = {f.pii_type for f in findings}
    expected_types = {
        "PAN_TARJETA",
        "NIT_COLOMBIA",
        "CEDULA_COLOMBIA",
        "EMAIL_PERSONAL",
        "TELEFONO_COLOMBIA",
        "CUENTA_BANCARIA",
    }

    assert detected_types == expected_types
    assert summary.findings_count == 6
    assert summary.luhn_rejected == 1
    assert summary.nit_rejected == 1

    # Privacidad por diseño: ninguna evidencia debe contener PII cruda completa
    all_evidence = " ".join(f.masked_evidence for f in findings)
    assert pan_raw not in all_evidence
    assert pan_fmt not in all_evidence
    assert nit_raw not in all_evidence
    assert "1000550999" not in all_evidence
    assert "ana.pruebas@ejemplo.example" not in all_evidence
    assert "300 555 8899" not in all_evidence
    assert "99010558899" not in all_evidence


def test_clean_file_yields_zero_findings_and_score_100(tmp_path: Path) -> None:
    """4. Un archivo limpio anonimizado arroja 0 hallazgos y puntaje 100 (A)."""
    clean_csv = tmp_path / "dataset_limpio.csv"
    clean_csv.write_text(
        "token_cliente,ciudad,tarjeta_enmascarada,correo_contacto,score_interno\n"
        "PSEUDO_a1b2c3d4e5f6,Cartagena,****-****-****-0366,[REDACTED_EMAIL],780\n"
        "PSEUDO_0f1e2d3c4b5a,Bogota,****-****-****-9912,[REDACTED_EMAIL],815\n",
        encoding="utf-8",
    )

    report = scan_path(clean_csv)
    assert report.total_findings == 0
    assert report.global_score == 100
    assert report.global_grade == "A"
    assert report.critical_count == 0


def test_mask_and_hmac_pseudonymize_leave_zero_residual_pii(tmp_path: Path) -> None:
    """5. Anonimización (mask) y seudonimización (HMAC-SHA256) dejan 0 PII residual."""
    pan_raw = _make_luhn_pan("411111550000042")
    pan_dash = f"{pan_raw[:4]}-{pan_raw[4:8]}-{pan_raw[8:12]}-{pan_raw[12:]}"
    pan_space = f"{pan_raw[:4]} {pan_raw[4:8]} {pan_raw[8:12]} {pan_raw[12:]}"
    nit_dv = compute_dian_nit_dv("900550777")
    nit_val = f"900550777-{nit_dv}"

    src_csv = tmp_path / "clientes_crudo.csv"
    src_csv.write_text(
        "cliente_id,cedula,nit_empresa,email,telefono,tarjeta_credito,cuenta_bancaria\n"
        f"CLI-1,1000550111,{nit_val},carlos@ejemplo.example,+57 300 555 0101,{pan_dash},99010550111\n"
        f"CLI-2,1000550111,{nit_val},CARLOS@ejemplo.example,300-555-0101,{pan_space},99010550111\n",
        encoding="utf-8",
    )

    pre_summary, _ = scan_file(src_csv)
    assert pre_summary.findings_count == 12

    # Modo 1: Enmascaramiento irreversible
    masked_csv = tmp_path / "clientes_masked.csv"
    mask_stats = anonymize_file(src_csv, masked_csv, mode="mask")
    post_mask_summary, _ = scan_file(masked_csv)
    assert mask_stats.total_transformations == 12
    assert post_mask_summary.findings_count == 0
    assert post_mask_summary.compliance_score == 100
    assert "[REDACTED_EMAIL]" in masked_csv.read_text(encoding="utf-8")

    # Modo 2: Seudonimización determinística HMAC-SHA256
    key = generate_ephemeral_key()
    pseudo_csv = tmp_path / "clientes_pseudo.csv"
    pseudo_stats = anonymize_file(
        src_csv, pseudo_csv, mode="pseudonymize", hmac_key=key
    )
    post_pseudo_summary, _ = scan_file(pseudo_csv)
    assert pseudo_stats.total_transformations == 12
    assert post_pseudo_summary.findings_count == 0
    assert post_pseudo_summary.compliance_score == 100

    # Integridad referencial: mismo PII con formato distinto produce igual token
    tok_dash = pseudonymize_value("PAN_TARJETA", pan_dash, key)
    tok_space = pseudonymize_value("PAN_TARJETA", pan_space, key)
    assert tok_dash == tok_space
    assert tok_dash.startswith("PSEUDO_") and len(tok_dash) == 19
    other_key = generate_ephemeral_key()
    assert pseudonymize_value("PAN_TARJETA", pan_dash, other_key) != tok_dash


def test_html_report_escapes_xss_payloads() -> None:
    """6. El reporte HTML escapa estrictamente payloads XSS en campos dinámicos."""
    xss_payload = "<script>alert('xss')</script>"
    img_payload = '"><img src=x onerror=alert(1)>'

    report = DLPScanReport(
        generated_at="2026-03-14 12:00:00 UTC",
        target_path=f"samples/{xss_payload}",
        files_scanned=1,
        total_findings=1,
        global_score=68,
        global_grade="D",
        counts_by_type={"PAN_TARJETA": 1},
        counts_by_severity={"CRITICAL": 1},
        luhn_rejected_total=0,
        nit_rejected_total=0,
        file_summaries=[
            FileScanSummary(
                file_name=f"archivo_{xss_payload}.csv",
                file_path="tmp",
                total_lines=1,
                findings_count=1,
                critical_count=1,
                high_count=0,
                medium_count=0,
                compliance_score=68,
                grade="D",
                counts_by_type={"PAN_TARJETA": 1},
            )
        ],
        findings=[
            PIIFinding(
                file_name=f"archivo_{xss_payload}.csv",
                line_number=2,
                pii_type="PAN_TARJETA",
                severity="CRITICAL",
                regulation="PCI-DSS v4.0 Req 3",
                masked_evidence=img_payload,
                column=xss_payload,
            )
        ],
    )

    rendered = render_html_report(report)
    assert "<script>alert('xss')</script>" not in rendered
    assert "<img src=x onerror=alert(1)>" not in rendered
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered


def test_cli_fail_on_critical_exit_code(tmp_path: Path) -> None:
    """7. La bandera --fail-on-critical devuelve código 1 ante críticos y 0 si está limpio."""
    pan_raw = _make_luhn_pan("453201550000088")
    dirty_dir = tmp_path / "dirty"
    dirty_dir.mkdir()
    (dirty_dir / "fuga.log").write_text(f"PAN detectado: {pan_raw}\n", encoding="utf-8")

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "limpio.log").write_text("Operacion sin PII.\n", encoding="utf-8")

    exit_dirty = main(
        [
            "--scan-dir",
            str(dirty_dir),
            "--report-json",
            str(tmp_path / "dirty.json"),
            "--report-html",
            str(tmp_path / "dirty.html"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_dirty == 1

    exit_clean = main(
        [
            "--scan-dir",
            str(clean_dir),
            "--report-json",
            str(tmp_path / "clean.json"),
            "--report-html",
            str(tmp_path / "clean.html"),
            "--no-charts",
            "--fail-on-critical",
        ]
    )
    assert exit_clean == 0
