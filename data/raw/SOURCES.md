# Fuentes de datos

Fechas en formato AAAA-MM-DD.

| Archivo | URL | Fecha de descarga | Versión |
|---|---|---|---|
| CISA_ICS_ADV_Master.csv | https://raw.githubusercontent.com/icsadvprj/ICS-Advisory-Project/7a2ffcf/ICS-CERT_ADV/CISA_ICS_ADV_Master.csv | 2026-10-13 | Commit 7a2ffcf (2026-10-09 03:58 UTC). Datos hasta el aviso del 2026-10-08. |
| known_exploited_vulnerabilities.csv | https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv | 2026-10-13 | El CSV no trae número de versión. Copia fija equivalente en el repositorio oficial de CISA en GitHub: https://raw.githubusercontent.com/cisagov/kev-data/be330da604b41a3b29c84b3f0a0122d6d2167417/known_exploited_vulnerabilities.csv (commit del 2026-10-08, mismas 1.739 filas). |
| epss_scores-2026-10-12.csv.gz | https://epss.empiricalsecurity.com/epss_scores-2026-10-12.csv.gz | 2026-10-13 | model_version v2026.06.15, score_date 2026-10-12 |
| epss_scores-2025-10-12.csv.gz (opcional) | https://epss.empiricalsecurity.com/epss_scores-2025-10-12.csv.gz | 2026-12-22 | model_version v2025.03.14, score_date 2025-10-12. Solo para `sql/07_prospective_check.sql` |

## Carga en SQLite (`data/ics_project.db`)

La carga original se hizo a mano con DB Browser for SQLite. `scripts/build_db.py` la repite con los mismos nombres de tabla y de columna.
| Tabla | Archivo | Filas cargadas | Filas esperadas |
|---|---|---|---|
| ics_raw | CISA_ICS_ADV_Master.csv | 4.067 | 4.067 registros (icsad_ID de 1 a 4067). El archivo tiene más líneas porque algunos campos llevan saltos de línea dentro. |
| kev_raw | known_exploited_vulnerabilities.csv | 1.739 | 1.739 CVE |
| epss_raw | epss_scores-2026-10-12.csv | 385.989 | 385.987 CVE + 2 filas sin datos (comentario y cabecera), importado sin cabecera |

## Notas
- **Fecha de corte del análisis:** 2026-10-12 (la del archivo EPSS).
- Los archivos de esta carpeta no se modifican.
- El archivo EPSS se guarda comprimido (`.gz`), tal como se descargó.
- Formato de fechas en el CSV de avisos ICS: americano (M/D/AAAA). Ejemplo: `10/8/2026` = 8 de octubre.
