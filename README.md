# Auditor de Privacidad PII y DLP (Ley 1581 de 2012 & PCI-DSS v4.0)

[![CI](https://github.com/codeuserbelike/auditor-privacidad-pii-dlpscan/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/auditor-privacidad-pii-dlpscan/actions/workflows/ci.yml)
![Python 3.14](https://img.shields.io/badge/Python-3.14-3776ab?logo=python&logoColor=white)
![Compliance](https://img.shields.io/badge/Compliance-Ley%201581%20%7C%20PCI--DSS%20v4.0-0ea5e9)
![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)

Herramienta defensiva de **Prevención de Fuga de Datos (DLP)**, clasificación de **PII colombiano** y **anonimización/seudonimización para pipelines analíticos y de Machine Learning**, diseñada para el contexto regulatorio del sector financiero en Colombia (**Ley 1581 de 2012 — Habeas Data**, **PCI-DSS v4.0** y **SARLAFT**).

---

## ¿Qué problema resuelve en banca y analítica?

En entornos bancarios, los equipos de **analítica, ciencia de datos, soporte PQRS y desarrollo** intercambian constantemente archivos CSV, JSON y bitácoras operativas. Una sola exportación sin sanitizar puede exponer números de tarjeta (**PAN**), **NITs**, **cédulas de ciudadanía** o **cuentas bancarias**, provocando incumplimientos graves ante la **Superintendencia de Industria y Comercio (SIC)** o auditorías **PCI-DSS**.

Este proyecto implementa un flujo completo de **Privacy-by-Design**:
1. **Validadores algorítmicos reales** para evitar falsos positivos típicos de escáneres basados solo en regex:
   - **Luhn (módulo 10)** para distinguir números de tarjeta reales (`PAN_TARJETA`) de referencias de orden o transacciones de 16 dígitos.
   - **Algoritmo oficial DIAN (módulo 11 con pesos primos `[3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71]`)** para validar el dígito de verificación (DV) de NITs colombianos.
2. **Motor DLP de 6 categorías PII** que siempre persiste **evidencia enmascarada** (`4111-****-****-0017`, `900***-1`, `c***@ejemplo.example`) y calcula un **Puntaje de Cumplimiento DLP (0–100, Calificación A–F)**.
3. **Anonimizador dual (`mask` y `pseudonymize` con HMAC-SHA256)** que convierte datasets sensibles en insumos seguros para analítica/ML manteniendo integridad referencial (`PSEUDO_<12hex>`) con clave efímera segura (`secrets.token_bytes(32)`).
4. **Calidad DevSecOps CI/CD**: bandera `--fail-on-critical` que bloquea pipelines si persisten hallazgos críticos PCI-DSS, reporte HTML en modo oscuro con escape estricto anti-XSS, pruebas automatizadas `pytest` y análisis estático SAST con **Bandit**.

---

## Arquitectura del Pipeline DLP

```mermaid
flowchart LR
    A["Archivos Entrada<br/>(CSV / JSON / Logs)"] --> B["Motor DLP<br/>(Regex + Contexto CSV)"]
    B --> C{"Filtros Algorítmicos<br/>Luhn mod-10 & DIAN mod-11"}
    C -- "Inválido (No PII)" --> D["Descartado<br/>(0 falsos positivos)"]
    C -- "Válido (PII Real)" --> E["Clasificador Normativo<br/>Ley 1581 / PCI-DSS / SARLAFT"]
    E --> F["Evidencia Enmascarada<br/>+ Score DLP (0-100)"]
    F --> G["Reportes y Gráficos<br/>JSON · HTML Dark · PNG"]
    F --> H{"CI Gate<br/>--fail-on-critical"}
    A --> I["Anonimizador DLP<br/>mask / HMAC-SHA256"]
    I --> J["Dataset Seguro ML<br/>(Re-escaneo = 0 fugas)"]
```

---

## Reglas de Detección y Mapeo Normativo

| Tipo PII | Severidad | Marco Regulatorio | Validación / Lógica | Evidencia Enmascarada |
| :--- | :--- | :--- | :--- | :--- |
| `PAN_TARJETA` | `CRITICAL` | PCI-DSS v4.0 Req 3 | 13–19 dígitos + **Luhn mod-10** | `4111-****-****-0017` |
| `NIT_COLOMBIA` | `HIGH` | Ley 1581 de 2012 | 9 dígitos + DV validado **DIAN mod-11** | `900***-1` |
| `CEDULA_COLOMBIA` | `HIGH` | Ley 1581 de 2012 | Contexto `CC`/`Cédula`/`documento` o columna CSV (6–10 dígitos) | `CC ****001` |
| `CUENTA_BANCARIA` | `HIGH` | Ley 1581 / SARLAFT | Contexto `cuenta ahorros/corriente` o columna CSV (9–14 dígitos) | `CTA ****0001` |
| `EMAIL_PERSONAL` | `MEDIUM` | Ley 1581 de 2012 | Patrón RFC estándar de correo electrónico | `c***@ejemplo.example` |
| `TELEFONO_COLOMBIA` | `MEDIUM` | Ley 1581 de 2012 | Prefijo `+57 3XX`, formato `3XX-XXX-XXXX` o columna CSV | `+57 3**-***-2001` |

---

## Resultados Reales de Ejecución (`samples/`)

### 1. Auditoría Inicial por Archivo

| Archivo Auditado | Registros / Líneas | Hallazgos PII | Críticos (PAN) | Descartados (Luhn / DIAN) | Puntaje DLP | Estado |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `export_clientes_raw.csv` | 150 | **785** | 110 | 150 Luhn / 0 DIAN | **3/100 (F)** | Expuesto |
| `soporte_pqrs.log` | 35 | **21** | 2 | 6 Luhn / 4 DIAN | **35/100 (F)** | Expuesto |
| `dataset_limpio_anonimizado.csv` | 35 | **0** | 0 | 0 / 0 | **100/100 (A)** | Limpio |
| **Consolidado Global** | **220** | **806** | **112** | **156 Luhn / 4 DIAN** | **46/100 (F)** | **CI Gate Bloqueado** |

> **Precisión algorítmica comprobada:** Las **156** referencias de orden/transacción de 16 dígitos (que no pasan Luhn mod-10) y los **4** códigos internos con dígito verificador inválido (que no pasan DIAN mod-11) fueron descartados automáticamente con **0 falsos positivos**.

### 2. Verificación Post-Anonimización (Cero Fugas Residuales)

Al transformar `samples/export_clientes_raw.csv` y re-escanear automáticamente ambos archivos resultantes con el motor DLP:

| Etapa / Modo DLP | Hallazgos PII | Transformaciones | Puntaje DLP | Integridad Referencial ML |
| :--- | :---: | :---: | :---: | :--- |
| `export_clientes_raw.csv` (Origen) | 785 | — | **3/100 (F)** | No apto para analítica |
| `output/export_clientes_enmascarado.csv` (`mask`) | **0** | 785 | **100/100 (A)** | Enmascaramiento irreversible (`****-****-****-0017`, `[REDACTED_EMAIL]`) |
| `output/export_clientes_pseudonimizado.csv` (`pseudonymize`) | **0** | 785 | **100/100 (A)** | Tokens determinísticos **HMAC-SHA256** (`PSEUDO_<12hex>`) para joins entre tablas |

---

## Visualizaciones Generadas

### Distribución de Hallazgos por Tipo de PII
![Hallazgos por tipo PII](docs/img/01_hallazgos_por_tipo_pii.png)

### Postura de Cumplimiento y Riesgo DLP por Archivo
![Riesgo por archivo](docs/img/02_riesgo_por_archivo.png)

### Cobertura Normativa (Ley 1581 / PCI-DSS) e Impacto de Anonimización
![Cobertura normativa DLP](docs/img/03_cobertura_normativa_dlp.png)

---

## Instalación y Uso (CLI)

Solo requiere `matplotlib` y `pytest` (toda la lógica criptográfica, validación y escaneo usa únicamente la librería estándar de Python):

```bash
pip install -r requirements.txt
```

### Comandos principales

```bash
# 1. Auditoría completa + demo de anonimización + verificación 0-fugas + reportes y gráficos
python main.py

# 2. Escanear un directorio específico y fallar CI/CD si existen tarjetas PAN expuestas (exit code 1)
python main.py --scan-dir samples --fail-on-critical

# 3. Seudonimizar un CSV para analítica/ML usando HMAC-SHA256 con clave efímera
python main.py --anonymize samples/export_clientes_raw.csv --mode pseudonymize

# 4. Enmascarar irreversiblemente un log PQRS de soporte
python main.py --anonymize samples/soporte_pqrs.log --mode mask --output output/soporte_pqrs_limpio.log

# 5. Ejecutar pruebas unitarias (7 tests)
python -m pytest -v
```

### Salidas generadas
- `reports/resumen_dlp.json`: resumen estructurado de auditoría y métricas de filtros algorítmicos (sin PII cruda).
- `output/reporte_dlp_pii.html`: reporte interactivo en modo oscuro con escape estricto anti-XSS (`html.escape`).
- `docs/img/*.png`: 3 visualizaciones listas para informes ejecutivos de cumplimiento.

---

## Estructura del Proyecto

```text
auditor-privacidad-pii-dlpscan/
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       └── ci.yml
├── docs/
│   └── img/
│       ├── 01_hallazgos_por_tipo_pii.png
│       ├── 02_riesgo_por_archivo.png
│       └── 03_cobertura_normativa_dlp.png
├── output/                              # Artefactos generados en ejecución (gitignored)
├── reports/
│   └── resumen_dlp.json                 # Métricas consolidadas sin PII cruda
├── samples/
│   ├── dataset_limpio_anonimizado.csv   # Muestra limpia (0 hallazgos, Score 100)
│   ├── export_clientes_raw.csv          # 150 clientes sintéticos + 150 refs no-Luhn
│   └── soporte_pqrs.log                 # Bitácora PQRS sintética con fugas accidentales
├── src/
│   ├── __init__.py
│   ├── anonymizer.py                    # Modos mask y pseudonymize (HMAC-SHA256)
│   ├── charts.py                        # Generación de 3 gráficos PNG en tema oscuro
│   ├── dlp_scanner.py                   # Motor DLP, redacción y scoring 0-100
│   ├── html_report.py                   # Reporte HTML dark-mode anti-XSS
│   └── validators.py                    # Luhn mod-10 y DIAN NIT mod-11
├── tests/
│   └── test_dlp.py                      # 7 pruebas unitarias (pytest)
├── GUIA_APRENDIZAJE.md                  # Guía de estudio técnico y 9 Q&A de entrevista
├── LICENSE
├── main.py                              # CLI principal y CI Quality Gate
├── README.md
└── requirements.txt
```

---

## Aviso de Datos Sintéticos y Uso Defensivo

Todos los archivos dentro de `samples/` contienen **datos 100% sintéticos y ficticios** generados con fines educativos y defensivos:
- Números de tarjeta con prefijos de prueba (`4532`, `4111`, `5500`, `3782`) válidos únicamente a nivel de checksum Luhn.
- NITs ficticios en rango sintético (`900550XXX`) con dígito de verificación calculado matemáticamente.
- Correos en el dominio reservado **RFC 2606** (`@ejemplo.example`) y teléfonos con prefijo ficticio `555`.
- **No contiene información personal real de ninguna persona natural ni jurídica.**

---

**Autor:** Orlando Mo Chen — Estudiante de Ingeniería de Sistemas, Universidad de Cartagena (Colombia).  
Licencia: [MIT](LICENSE) © 2026.
