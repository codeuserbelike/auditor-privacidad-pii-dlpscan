"""Validadores algorítmicos para detección DLP sin falsos positivos.

Implementa:
1. Algoritmo de Luhn (módulo 10) para validar números de tarjeta (PAN - PCI-DSS).
2. Algoritmo oficial DIAN (módulo 11 con pesos primos) para validar NITs colombianos.
"""

from __future__ import annotations

import re

# Pesos primos oficiales de la DIAN (Colombia) aplicados de derecha a izquierda
# sobre los dígitos base del NIT (hasta 15 dígitos).
DIAN_NIT_WEIGHTS: tuple[int, ...] = (
    3,
    7,
    13,
    17,
    19,
    23,
    29,
    37,
    41,
    43,
    47,
    53,
    59,
    67,
    71,
)

_NIT_FORMAT_RE = re.compile(r"^\s*(\d{1,3}(?:\.\d{3}){2}|\d{8,10})\s*-\s*(\d)\s*$")


def strip_card_separators(value: str) -> str:
    """Elimina espacios y guiones de una cadena candidata a PAN."""
    return value.replace(" ", "").replace("-", "").strip()


def is_valid_luhn(digits: str) -> bool:
    """Valida una secuencia numérica usando el algoritmo de Luhn (módulo 10).

    Acepta dígitos puros o formateados con espacios/guiones. Rechaza cadenas
    no numéricas, secuencias menores a 2 dígitos o secuencias compuestas
    únicamente por ceros.
    """
    if not isinstance(digits, str):
        return False

    clean = strip_card_separators(digits)
    if len(clean) < 2 or not clean.isdigit():
        return False
    if set(clean) == {"0"}:
        return False

    total = 0
    # Recorremos de derecha a izquierda duplicando cada segundo dígito
    for idx, ch in enumerate(reversed(clean)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num

    return total % 10 == 0


def compute_luhn_check_digit(partial_digits: str) -> str:
    """Calcula el dígito de verificación Luhn para un prefijo numérico sintético."""
    clean = strip_card_separators(partial_digits)
    if not clean or not clean.isdigit():
        raise ValueError("El prefijo numérico debe contener solo dígitos.")

    total = 0
    # Como agregaremos el dígito verificador al final, los índices se desplazan +1
    for idx, ch in enumerate(reversed(clean)):
        num = int(ch)
        if idx % 2 == 0:
            num *= 2
            if num > 9:
                num -= 9
        total += num

    check_digit = (10 - (total % 10)) % 10
    return str(check_digit)


def compute_dian_nit_dv(nit_base: str | int) -> int:
    """Calcula el Dígito de Verificación (DV) de un NIT colombiano según la DIAN.

    Aplica los pesos primos oficiales [3, 7, 13, 17, 19, 23, 29, 37, 41, 43,
    47, 53, 59, 67, 71] de derecha a izquierda, toma el residuo módulo 11 y:
    - Si el residuo es 0 o 1, el DV es ese mismo residuo.
    - En caso contrario, el DV es (11 - residuo).
    """
    raw = str(nit_base).replace(".", "").replace(" ", "").strip()
    if not raw or not raw.isdigit():
        raise ValueError("La base del NIT debe contener únicamente dígitos.")
    if len(raw) > len(DIAN_NIT_WEIGHTS):
        raise ValueError(
            f"La base del NIT no puede exceder {len(DIAN_NIT_WEIGHTS)} dígitos."
        )

    weighted_sum = sum(
        int(digit) * weight
        for digit, weight in zip(reversed(raw), DIAN_NIT_WEIGHTS)
    )
    remainder = weighted_sum % 11
    return remainder if remainder in (0, 1) else 11 - remainder


def is_valid_colombian_nit(nit_str: str) -> bool:
    """Valida si una cadena corresponde a un NIT colombiano con DV DIAN válido.

    Acepta formatos como '900123456-8' o '900.123.456-8' (8 a 10 dígitos base
    más un dígito verificador separado por guion).
    """
    if not isinstance(nit_str, str):
        return False

    match = _NIT_FORMAT_RE.match(nit_str)
    if not match:
        return False

    base_part, dv_part = match.group(1), match.group(2)
    base_digits = base_part.replace(".", "")
    if set(base_digits) == {"0"}:
        return False

    expected_dv = compute_dian_nit_dv(base_digits)
    return int(dv_part) == expected_dv
