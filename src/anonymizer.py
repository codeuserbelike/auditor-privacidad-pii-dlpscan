"""Módulo de anonimización irreversible y seudonimización determinística (HMAC-SHA256).

Transforma archivos CSV, JSON o logs con PII en datasets seguros aptos para
analítica y entrenamiento de modelos de Machine Learning:
- Modo 'mask': enmascaramiento parcial/irreversible (p. ej. '****-****-****-0366',
  '[REDACTED_EMAIL]').
- Modo 'pseudonymize': tokens determinísticos HMAC-SHA256 ('PSEUDO_<12hex>') que
  preservan la integridad referencial entre tablas sin exponer PII real.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import re
import secrets
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.dlp_scanner import (
    detect_csv_column_pii_type,
    find_pii_matches_in_text,
    is_already_redacted,
)
from src.validators import strip_card_separators

VALID_MODES: frozenset[str] = frozenset({"mask", "pseudonymize"})


@dataclass(frozen=True)
class AnonymizationStats:
    """Métricas de transformación tras anonimizar o seudonimizar un archivo."""

    input_file: str
    output_file: str
    mode: str
    total_transformations: int
    counts_by_type: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serializa las estadísticas de transformación a diccionario."""
        return asdict(self)


def generate_ephemeral_key() -> bytes:
    """Genera una clave criptográfica efímera de 256 bits para HMAC-SHA256."""
    return secrets.token_bytes(32)


def normalize_pii_value(pii_type: str, raw_value: str) -> str:
    """Normaliza un valor PII antes del HMAC para preservar cruces entre fuentes."""
    val = raw_value.strip()
    if pii_type == "PAN_TARJETA":
        return strip_card_separators(val)
    if pii_type == "NIT_COLOMBIA":
        return val.replace(".", "").replace(" ", "")
    if pii_type == "EMAIL_PERSONAL":
        return val.lower()
    if pii_type == "TELEFONO_COLOMBIA":
        digits = re.sub(r"\D", "", val)
        if len(digits) == 12 and digits.startswith("57"):
            return digits[2:]
        return digits
    if pii_type in {"CEDULA_COLOMBIA", "CUENTA_BANCARIA"}:
        return re.sub(r"\D", "", val)
    return val


def mask_value(pii_type: str, raw_value: str) -> str:
    """Aplica enmascaramiento irreversible según el tipo de PII detectado."""
    if pii_type == "PAN_TARJETA":
        digits = strip_card_separators(raw_value)
        tail = digits[-4:] if len(digits) >= 4 else "****"
        return f"****-****-****-{tail}"
    if pii_type == "EMAIL_PERSONAL":
        return "[REDACTED_EMAIL]"
    if pii_type == "NIT_COLOMBIA":
        return "[REDACTED_NIT]"
    if pii_type == "CEDULA_COLOMBIA":
        return "[REDACTED_CC]"
    if pii_type == "TELEFONO_COLOMBIA":
        return "[REDACTED_PHONE]"
    if pii_type == "CUENTA_BANCARIA":
        return "[REDACTED_ACCOUNT]"
    return "[REDACTED]"


def pseudonymize_value(pii_type: str, raw_value: str, hmac_key: bytes) -> str:
    """Genera un token determinístico HMAC-SHA256 ('PSEUDO_<12hex>')."""
    normalized = normalize_pii_value(pii_type, raw_value)
    payload = f"{pii_type}:{normalized}".encode("utf-8")
    digest = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()[:12]
    return f"PSEUDO_{digest}"


def _transform_value(
    pii_type: str, raw_value: str, mode: str, hmac_key: bytes | None
) -> str:
    """Transforma un valor PII individual según el modo configurado."""
    if mode == "mask":
        return mask_value(pii_type, raw_value)
    if hmac_key is None:
        raise ValueError("El modo 'pseudonymize' requiere una clave HMAC.")
    return pseudonymize_value(pii_type, raw_value, hmac_key)


def anonymize_text(
    text: str,
    mode: str = "mask",
    hmac_key: bytes | None = None,
) -> tuple[str, Counter[str]]:
    """Anonimiza o seudonimiza todas las coincidencias PII dentro de una cadena."""
    if mode not in VALID_MODES:
        raise ValueError(f"Modo inválido '{mode}'. Use: {sorted(VALID_MODES)}")

    key = hmac_key
    if mode == "pseudonymize" and key is None:
        key = generate_ephemeral_key()

    matches, _, _ = find_pii_matches_in_text(text)
    if not matches:
        return text, Counter()

    counts: Counter[str] = Counter()
    parts: list[str] = []
    cursor = 0
    for tm in matches:
        parts.append(text[cursor : tm.start])
        replacement = _transform_value(tm.pii_type, tm.raw_value, mode, key)
        parts.append(replacement)
        counts[tm.pii_type] += 1
        cursor = tm.end
    parts.append(text[cursor:])
    return "".join(parts), counts


def anonymize_file(
    input_path: Path,
    output_path: Path,
    mode: str = "mask",
    hmac_key: bytes | None = None,
) -> AnonymizationStats:
    """Anonimiza un archivo CSV, JSON o texto/log y guarda la versión segura."""
    if mode not in VALID_MODES:
        raise ValueError(f"Modo inválido '{mode}'. Use: {sorted(VALID_MODES)}")

    src = Path(input_path)
    dst = Path(output_path)
    if not src.exists():
        raise FileNotFoundError(f"Archivo de entrada no encontrado: {src}")

    key = hmac_key
    if mode == "pseudonymize" and key is None:
        key = generate_ephemeral_key()

    dst.parent.mkdir(parents=True, exist_ok=True)
    counts: Counter[str] = Counter()

    if src.suffix.lower() == ".csv":
        with src.open("r", encoding="utf-8-sig", newline="") as fin:
            reader = csv.DictReader(fin)
            fieldnames = list(reader.fieldnames or [])
            rows_out: list[dict[str, str]] = []

            for row in reader:
                new_row: dict[str, str] = {}
                for col_name in fieldnames:
                    raw_val = row.get(col_name, "")
                    cell = "" if raw_val is None else str(raw_val)
                    if not cell.strip() or is_already_redacted(cell):
                        new_row[col_name] = cell
                        continue

                    transformed, cell_counts = anonymize_text(
                        cell, mode=mode, hmac_key=key
                    )
                    if cell_counts:
                        counts.update(cell_counts)
                        new_row[col_name] = transformed
                        continue

                    # Aplica contexto de encabezado CSV si la celda es solo numérica
                    col_type = detect_csv_column_pii_type(col_name, cell)
                    if col_type:
                        new_row[col_name] = _transform_value(
                            col_type, cell, mode, key
                        )
                        counts[col_type] += 1
                    else:
                        new_row[col_name] = cell
                rows_out.append(new_row)

        with dst.open("w", encoding="utf-8", newline="") as fout:
            writer = csv.DictWriter(fout, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows_out)
    else:
        with src.open("r", encoding="utf-8", errors="replace") as fin:
            lines_out: list[str] = []
            for line in fin:
                transformed, line_counts = anonymize_text(
                    line, mode=mode, hmac_key=key
                )
                counts.update(line_counts)
                lines_out.append(transformed)

        dst.write_text("".join(lines_out), encoding="utf-8")

    return AnonymizationStats(
        input_file=str(src),
        output_file=str(dst),
        mode=mode,
        total_transformations=sum(counts.values()),
        counts_by_type=dict(counts),
    )
