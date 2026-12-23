"""Motor DLP de detección, clasificación y scoring de privacidad (Ley 1581 & PCI-DSS v4.0).

Escanea archivos CSV, JSON y texto/logs en busca de 6 categorías de PII y datos
financieros colombianos. Nunca persiste ni imprime PII en texto claro: toda
evidencia almacenada en hallazgos y reportes está enmascarada/redactada.
"""

from __future__ import annotations

import csv
import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.validators import (
    is_valid_colombian_nit,
    is_valid_luhn,
    strip_card_separators,
)

SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".csv", ".json", ".log", ".txt", ".tsv"}
)

# Metadatos normativos de los 6 tipos de PII / datos financieros soportados
PII_RULES_METADATA: dict[str, dict[str, str]] = {
    "PAN_TARJETA": {
        "label": "Tarjeta Pago (PAN)",
        "severity": "CRITICAL",
        "regulation": "PCI-DSS v4.0 Req 3",
        "regulation_group": "PCI-DSS v4.0 Req 3 (Tarjetas)",
        "description": (
            "Número primario de cuenta (PAN) de 13-19 dígitos validado mediante "
            "checksum Luhn mod-10."
        ),
        "remediation": (
            "Eliminar PAN en texto claro, aplicar tokenización o truncamiento "
            "(máx. primeros 6 y últimos 4 dígitos) conforme a PCI-DSS Req 3.4."
        ),
    },
    "NIT_COLOMBIA": {
        "label": "NIT Colombia (DIAN)",
        "severity": "HIGH",
        "regulation": "Ley 1581 de 2012",
        "regulation_group": "Ley 1581 (Identidad y Tributario)",
        "description": (
            "Número de Identificación Tributaria colombiano (9 dígitos + DV) "
            "validado con algoritmo módulo-11 de la DIAN."
        ),
        "remediation": (
            "Pseudonimizar con HMAC-SHA256 o enmascarar antes de compartir "
            "exportaciones con áreas analíticas o terceros."
        ),
    },
    "CEDULA_COLOMBIA": {
        "label": "Cédula de Ciudadanía",
        "severity": "HIGH",
        "regulation": "Ley 1581 de 2012",
        "regulation_group": "Ley 1581 (Identidad y Tributario)",
        "description": (
            "Documento de identidad colombiano (CC / Cédula) de 6 a 10 dígitos "
            "detectado por contexto léxico o columna estructurada."
        ),
        "remediation": (
            "Reemplazar por identificador seudonimizado determinístico para "
            "pipelines de analítica y restringir acceso al maestro de clientes."
        ),
    },
    "CUENTA_BANCARIA": {
        "label": "Cuenta Bancaria",
        "severity": "HIGH",
        "regulation": "Ley 1581 / SARLAFT",
        "regulation_group": "Ley 1581 / SARLAFT (Financiero)",
        "description": (
            "Número de cuenta de ahorros o corriente (9-14 dígitos) expuesto en "
            "archivos de intercambio o bitácoras."
        ),
        "remediation": (
            "Aplicar enmascaramiento parcial o tokenización HMAC y habilitar "
            "controles de cifrado en reposo."
        ),
    },
    "EMAIL_PERSONAL": {
        "label": "Correo Electrónico",
        "severity": "MEDIUM",
        "regulation": "Ley 1581 de 2012",
        "regulation_group": "Ley 1581 (Datos de Contacto)",
        "description": (
            "Dirección de correo electrónico personal clasificada como dato "
            "personal de contacto bajo Ley 1581."
        ),
        "remediation": (
            "Suprimir correos directos en datasets de entrenamiento ML y "
            "conservar solo autorización verificada de tratamiento."
        ),
    },
    "TELEFONO_COLOMBIA": {
        "label": "Teléfono Colombia (+57)",
        "severity": "MEDIUM",
        "regulation": "Ley 1581 de 2012",
        "regulation_group": "Ley 1581 (Datos de Contacto)",
        "description": (
            "Número móvil o fijo colombiano (+57 3XX / 3XX-XXX-XXXX) expuesto "
            "en registros operativos o exportaciones."
        ),
        "remediation": (
            "Enmascarar líneas telefónicas en logs PQRS y aplicar principio de "
            "minimización de datos."
        ),
    },
}

# Expresiones regulares compiladas para detección en texto plano, logs, JSON y celdas CSV
PAN_RE = re.compile(
    r"(?<![0-9A-Za-z_+])("
    r"\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{1,3})?"
    r"|\d{4}[ -]\d{6}[ -]\d{4,5}"
    r"|\d{13,19}"
    r")(?![0-9A-Za-z_])"
)

EMAIL_RE = re.compile(
    r"(?<![0-9A-Za-z._%+-])"
    r"([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})"
    r"(?![0-9A-Za-z_%+-])"
)

NIT_RE = re.compile(
    r"(?<![0-9A-Za-z_])((?:\d{9}|\d{3}\.\d{3}\.\d{3})-\d)(?![0-9A-Za-z_])"
)

PHONE_CO_PREFIX_RE = re.compile(
    r"(?<![0-9A-Za-z_])"
    r"(\+57[\s.-]?(?:3\d{2}|60[1-8])[\s.-]?\d{3}[\s.-]?\d{4})"
    r"(?![0-9A-Za-z_])"
)

PHONE_CO_FORMATTED_RE = re.compile(
    r"(?<![0-9A-Za-z_+])(3\d{2}[\s.-]\d{3}[\s.-]\d{4})(?![0-9A-Za-z_])"
)

PHONE_CO_CONTEXT_RE = re.compile(
    r"(?i)\b(?:tel[eé]fono|tel\.?|cel(?:ular)?|m[oó]vil|whatsapp|contacto)\b"
    r"[\s:#=.\"-]{1,8}(3\d{9})(?![0-9A-Za-z_])"
)

ACCOUNT_CONTEXT_RE = re.compile(
    r"(?i)\b(?:cuenta(?:\s+(?:de\s+)?(?:ahorros?|corriente|bancaria))?"
    r"|cta\.?(?:\s+(?:de\s+)?(?:ahorros?|corriente|cte\.?))?"
    r"|nro\.?\s*cuenta|numero_cuenta|cuenta_bancaria)\b"
    r"[\s:#=.\"-]{1,8}((?:\d{3,4}[- ]?\d{4,6}[- ]?\d{2,4})|\d{9,14})(?![0-9A-Za-z_])"
)

CEDULA_CONTEXT_RE = re.compile(
    r"(?i)\b(?:c\.?\s*c\.?|c[eé]dula(?:\s+de\s+ciudadan[ií]a)?"
    r"|documento(?:\s+de\s+identidad)?|doc_identidad|identificaci[oó]n)\b"
    r"[\s:#=.\"-]{1,8}(?:No\.?\s*|Nro\.?\s*)?"
    r"(\d{1,3}(?:\.\d{3}){1,2}|\d{6,10})(?![0-9A-Za-z_])"
)

# Encabezados de columnas CSV que aportan contexto semántico para PII estructurado
CEDULA_HEADERS: frozenset[str] = frozenset(
    {
        "cedula",
        "cédula",
        "cc",
        "documento",
        "doc_identidad",
        "documento_cc",
        "identificacion",
        "identificación",
        "numero_documento",
    }
)
ACCOUNT_HEADERS: frozenset[str] = frozenset(
    {
        "cuenta",
        "cuenta_bancaria",
        "cuenta_ahorros",
        "cuenta_corriente",
        "nro_cuenta",
        "numero_cuenta",
    }
)
PHONE_HEADERS: frozenset[str] = frozenset(
    {"telefono", "teléfono", "celular", "movil", "móvil", "tel_contacto"}
)

_CEDULA_CELL_RE = re.compile(r"^\d{1,3}(?:\.\d{3}){1,2}$|^\d{6,10}$")
_ACCOUNT_CELL_RE = re.compile(r"^(?:\d{3,4}[- ]?\d{4,6}[- ]?\d{2,4}|\d{9,14})$")
_PHONE_CELL_RE = re.compile(r"^(?:3\d{9}|60[1-8]\d{7})$")


@dataclass(frozen=True)
class TextMatch:
    """Coincidencia interna con posición exacta del valor sensible en una línea."""

    pii_type: str
    start: int
    end: int
    raw_value: str


@dataclass(frozen=True)
class PIIFinding:
    """Hallazgo DLP individual con evidencia estrictamente redactada/enmascarada."""

    file_name: str
    line_number: int
    pii_type: str
    severity: str
    regulation: str
    masked_evidence: str
    column: str | None = None
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convierte el hallazgo a diccionario serializable en JSON."""
        return asdict(self)


@dataclass
class FileScanSummary:
    """Resumen de exposición PII y puntaje de cumplimiento para un archivo."""

    file_name: str
    file_path: str
    total_lines: int
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    compliance_score: int
    grade: str
    counts_by_type: dict[str, int] = field(default_factory=dict)
    luhn_rejected: int = 0
    nit_rejected: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serializa el resumen del archivo."""
        return asdict(self)


@dataclass
class DLPScanReport:
    """Reporte consolidado de auditoría DLP y cumplimiento de privacidad."""

    generated_at: str
    target_path: str
    files_scanned: int
    total_findings: int
    global_score: int
    global_grade: str
    counts_by_type: dict[str, int]
    counts_by_severity: dict[str, int]
    luhn_rejected_total: int
    nit_rejected_total: int
    file_summaries: list[FileScanSummary]
    findings: list[PIIFinding]
    anonymization_verification: dict[str, Any] | None = None

    @property
    def critical_count(self) -> int:
        """Retorna el total de hallazgos CRITICAL detectados."""
        return self.counts_by_severity.get("CRITICAL", 0)

    def to_dict(self, max_sample_findings: int = 100) -> dict[str, Any]:
        """Serializa el reporte a diccionario JSON sin exponer nunca PII cruda."""
        return {
            "generated_at": self.generated_at,
            "target_path": self.target_path,
            "files_scanned": self.files_scanned,
            "total_findings": self.total_findings,
            "global_score": self.global_score,
            "global_grade": self.global_grade,
            "counts_by_type": self.counts_by_type,
            "counts_by_severity": self.counts_by_severity,
            "algorithmic_filters": {
                "luhn_rejected_candidates": self.luhn_rejected_total,
                "dian_nit_rejected_candidates": self.nit_rejected_total,
            },
            "file_summaries": [fs.to_dict() for fs in self.file_summaries],
            "anonymization_verification": self.anonymization_verification,
            "sample_findings": [
                f.to_dict() for f in self.findings[:max_sample_findings]
            ],
        }


def score_to_grade(score: int) -> str:
    """Convierte un puntaje de cumplimiento DLP (0-100) a calificación A-F."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def is_already_redacted(value: str) -> bool:
    """Detecta si una celda completa ya fue enmascarada o seudonimizada."""
    stripped = value.strip()
    if not stripped:
        return True
    if stripped.startswith(("PSEUDO_", "[REDACTED_", "****")):
        return True
    return False


def redact_evidence(pii_type: str, raw_value: str) -> str:
    """Genera evidencia enmascarada segura para reportes (nunca PII completa)."""
    value = raw_value.strip()

    if pii_type == "PAN_TARJETA":
        digits = strip_card_separators(value)
        if len(digits) == 16:
            return f"{digits[:4]}-****-****-{digits[-4:]}"
        if len(digits) >= 8:
            hidden = "*" * (len(digits) - 8)
            return f"{digits[:4]}-{hidden}-{digits[-4:]}"
        return "****-****"

    if pii_type == "NIT_COLOMBIA":
        clean = value.replace(".", "").replace(" ", "")
        if "-" in clean:
            base, dv = clean.split("-", 1)
            return f"{base[:3]}***-{dv}"
        return "900***-*"

    if pii_type == "EMAIL_PERSONAL":
        if "@" in value:
            local, domain = value.split("@", 1)
            prefix = local[0] if local else "*"
            return f"{prefix}***@{domain}"
        return "***@***"

    if pii_type == "CEDULA_COLOMBIA":
        digits = re.sub(r"\D", "", value)
        tail = digits[-3:] if len(digits) >= 3 else "***"
        return f"CC ****{tail}"

    if pii_type == "TELEFONO_COLOMBIA":
        digits = re.sub(r"\D", "", value)
        has_prefix = value.startswith("+57") or (len(digits) == 12 and digits.startswith("57"))
        local_digits = digits[2:] if len(digits) == 12 and digits.startswith("57") else digits
        first = local_digits[0] if local_digits else "3"
        tail = local_digits[-4:] if len(local_digits) >= 4 else "****"
        return f"+57 {first}**-***-{tail}" if has_prefix else f"{first}**-***-{tail}"

    if pii_type == "CUENTA_BANCARIA":
        digits = re.sub(r"\D", "", value)
        tail = digits[-4:] if len(digits) >= 4 else "****"
        return f"CTA ****{tail}"

    return "[REDACTED]"


def compute_compliance_score(counts_by_type: dict[str, int]) -> int:
    """Calcula el puntaje de cumplimiento de privacidad (0-100; 100 = 0 hallazgos).

    Combina penalización base por categoría regulatoria expuesta + factor
    logarítmico acotado por volumen, garantizando que incluso una fuga puntual
    de PAN (CRITICAL / PCI-DSS) degrade de inmediato la calificación.
    """
    if not counts_by_type or sum(counts_by_type.values()) == 0:
        return 100

    penalty = 0
    for pii_type, count in counts_by_type.items():
        if count <= 0:
            continue
        severity = PII_RULES_METADATA.get(pii_type, {}).get("severity", "LOW")
        if severity == "CRITICAL":
            penalty += 30 + min(12, int(round(1.8 * math.log2(1 + count))))
        elif severity == "HIGH":
            penalty += 5 + min(8, int(round(1.2 * math.log2(1 + count))))
        elif severity == "MEDIUM":
            penalty += 3 + min(5, int(round(0.8 * math.log2(1 + count))))
        else:
            penalty += 2

    return max(0, 100 - penalty)


def _overlaps(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    """Verifica si el intervalo [start, end) solapa con alguna detección previa."""
    start, end = span
    return any(start < occ_end and end > occ_start for occ_start, occ_end in occupied)


def find_pii_matches_in_text(text: str) -> tuple[list[TextMatch], int, int]:
    """Detecta coincidencias PII en una cadena aplicando filtros algorítmicos.

    Retorna (lista_de_coincidencias_no_solapadas, rechazados_luhn, rechazados_nit).
    """
    if not text:
        return [], 0, 0

    matches: list[TextMatch] = []
    occupied: list[tuple[int, int]] = []
    luhn_rejected = 0
    nit_rejected = 0

    # 1. PAN_TARJETA (prioridad máxima, validado con Luhn mod-10)
    for m in PAN_RE.finditer(text):
        span = m.span(1)
        raw = m.group(1)
        digits = strip_card_separators(raw)
        if not (13 <= len(digits) <= 19):
            continue
        if is_valid_luhn(digits):
            matches.append(TextMatch("PAN_TARJETA", span[0], span[1], raw))
            occupied.append(span)
        else:
            luhn_rejected += 1

    # 2. EMAIL_PERSONAL
    for m in EMAIL_RE.finditer(text):
        span = m.span(1)
        if not _overlaps(span, occupied):
            matches.append(TextMatch("EMAIL_PERSONAL", span[0], span[1], m.group(1)))
            occupied.append(span)

    # 3. NIT_COLOMBIA (validado con algoritmo módulo-11 DIAN)
    for m in NIT_RE.finditer(text):
        span = m.span(1)
        if _overlaps(span, occupied):
            continue
        raw = m.group(1)
        if is_valid_colombian_nit(raw):
            matches.append(TextMatch("NIT_COLOMBIA", span[0], span[1], raw))
            occupied.append(span)
        else:
            nit_rejected += 1

    # 4. TELEFONO_COLOMBIA (+57, formato 3XX-XXX-XXXX o contextual)
    for pattern in (PHONE_CO_PREFIX_RE, PHONE_CO_FORMATTED_RE, PHONE_CO_CONTEXT_RE):
        for m in pattern.finditer(text):
            span = m.span(1)
            if not _overlaps(span, occupied):
                matches.append(
                    TextMatch("TELEFONO_COLOMBIA", span[0], span[1], m.group(1))
                )
                occupied.append(span)

    # 5. CUENTA_BANCARIA (contextual, 9-14 dígitos)
    for m in ACCOUNT_CONTEXT_RE.finditer(text):
        span = m.span(1)
        if _overlaps(span, occupied):
            continue
        raw = m.group(1)
        digits = re.sub(r"\D", "", raw)
        if 9 <= len(digits) <= 14:
            matches.append(TextMatch("CUENTA_BANCARIA", span[0], span[1], raw))
            occupied.append(span)

    # 6. CEDULA_COLOMBIA (contextual, 6-10 dígitos)
    for m in CEDULA_CONTEXT_RE.finditer(text):
        span = m.span(1)
        if _overlaps(span, occupied):
            continue
        raw = m.group(1)
        digits = re.sub(r"\D", "", raw)
        if 6 <= len(digits) <= 10:
            matches.append(TextMatch("CEDULA_COLOMBIA", span[0], span[1], raw))
            occupied.append(span)

    matches.sort(key=lambda item: item.start)
    return matches, luhn_rejected, nit_rejected


def detect_csv_column_pii_type(header_name: str, cell_value: str) -> str | None:
    """Clasifica una celda CSV usando el contexto semántico del encabezado."""
    val = cell_value.strip()
    if not val or val.upper() in {"N/A", "NA", "NONE", "NULL", "-"}:
        return None
    if is_already_redacted(val):
        return None

    col = header_name.strip().lower()
    if col in CEDULA_HEADERS and _CEDULA_CELL_RE.match(val):
        digits = re.sub(r"\D", "", val)
        if 6 <= len(digits) <= 10:
            return "CEDULA_COLOMBIA"

    if col in ACCOUNT_HEADERS and _ACCOUNT_CELL_RE.match(val):
        digits = re.sub(r"\D", "", val)
        if 9 <= len(digits) <= 14:
            return "CUENTA_BANCARIA"

    if col in PHONE_HEADERS:
        compact = re.sub(r"[\s.-]", "", val)
        if _PHONE_CELL_RE.match(compact):
            return "TELEFONO_COLOMBIA"

    return None


def _build_finding(
    file_name: str,
    line_number: int,
    pii_type: str,
    raw_value: str,
    column: str | None = None,
) -> PIIFinding:
    """Construye un hallazgo PII aplicando enmascaramiento inmediato."""
    meta = PII_RULES_METADATA[pii_type]
    return PIIFinding(
        file_name=file_name,
        line_number=line_number,
        pii_type=pii_type,
        severity=meta["severity"],
        regulation=meta["regulation"],
        masked_evidence=redact_evidence(pii_type, raw_value),
        column=column,
        remediation=meta["remediation"],
    )


def scan_file(file_path: Path) -> tuple[FileScanSummary, list[PIIFinding]]:
    """Escanea un archivo individual (CSV, JSON o texto/log) buscando fugas PII."""
    path = Path(file_path)
    findings: list[PIIFinding] = []
    luhn_rejected_total = 0
    nit_rejected_total = 0
    total_lines = 0

    suffix = path.suffix.lower()

    if suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row_idx, row in enumerate(reader, start=2):
                total_lines += 1
                for col_name, raw_cell in row.items():
                    if col_name is None or raw_cell is None:
                        continue
                    cell_text = str(raw_cell).strip()
                    if not cell_text or is_already_redacted(cell_text):
                        continue

                    text_matches, luhn_rej, nit_rej = find_pii_matches_in_text(cell_text)
                    luhn_rejected_total += luhn_rej
                    nit_rejected_total += nit_rej

                    matched_types: set[str] = set()
                    for tm in text_matches:
                        findings.append(
                            _build_finding(
                                path.name,
                                row_idx,
                                tm.pii_type,
                                tm.raw_value,
                                column=col_name,
                            )
                        )
                        matched_types.add(tm.pii_type)

                    # Contexto por nombre de columna para campos numéricos sin etiqueta
                    col_type = detect_csv_column_pii_type(col_name, cell_text)
                    if col_type and col_type not in matched_types:
                        findings.append(
                            _build_finding(
                                path.name,
                                row_idx,
                                col_type,
                                cell_text,
                                column=col_name,
                            )
                        )
    else:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line_idx, line in enumerate(fh, start=1):
                total_lines += 1
                text_matches, luhn_rej, nit_rej = find_pii_matches_in_text(line)
                luhn_rejected_total += luhn_rej
                nit_rejected_total += nit_rej
                for tm in text_matches:
                    findings.append(
                        _build_finding(
                            path.name,
                            line_idx,
                            tm.pii_type,
                            tm.raw_value,
                        )
                    )

    type_counts = dict(Counter(f.pii_type for f in findings))
    sev_counts = Counter(f.severity for f in findings)
    score = compute_compliance_score(type_counts)

    summary = FileScanSummary(
        file_name=path.name,
        file_path=path.as_posix(),
        total_lines=total_lines,
        findings_count=len(findings),
        critical_count=sev_counts.get("CRITICAL", 0),
        high_count=sev_counts.get("HIGH", 0),
        medium_count=sev_counts.get("MEDIUM", 0),
        compliance_score=score,
        grade=score_to_grade(score),
        counts_by_type=type_counts,
        luhn_rejected=luhn_rejected_total,
        nit_rejected=nit_rejected_total,
    )
    return summary, findings


def scan_path(target: Path) -> DLPScanReport:
    """Escanea un archivo o directorio completo y construye el reporte DLP."""
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"La ruta especificada no existe: {target_path}")

    if target_path.is_file():
        files_to_scan = [target_path]
    else:
        files_to_scan = sorted(
            p
            for p in target_path.rglob("*")
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
        )

    file_summaries: list[FileScanSummary] = []
    all_findings: list[PIIFinding] = []
    luhn_rejected_total = 0
    nit_rejected_total = 0

    for file_item in files_to_scan:
        summary, file_findings = scan_file(file_item)
        file_summaries.append(summary)
        all_findings.extend(file_findings)
        luhn_rejected_total += summary.luhn_rejected
        nit_rejected_total += summary.nit_rejected

    counts_by_type = dict(Counter(f.pii_type for f in all_findings))
    counts_by_severity = dict(Counter(f.severity for f in all_findings))

    if file_summaries:
        global_score = int(
            round(
                sum(fs.compliance_score for fs in file_summaries)
                / len(file_summaries)
            )
        )
    else:
        global_score = 100

    return DLPScanReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        target_path=str(target_path),
        files_scanned=len(file_summaries),
        total_findings=len(all_findings),
        global_score=global_score,
        global_grade=score_to_grade(global_score),
        counts_by_type=counts_by_type,
        counts_by_severity=counts_by_severity,
        luhn_rejected_total=luhn_rejected_total,
        nit_rejected_total=nit_rejected_total,
        file_summaries=file_summaries,
        findings=all_findings,
    )


def export_report_json(report: DLPScanReport, output_path: Path) -> Path:
    """Exporta el resumen del reporte DLP en formato JSON UTF-8."""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return output
