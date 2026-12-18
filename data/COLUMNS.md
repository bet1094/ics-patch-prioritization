# Columnas seleccionadas

Decisión tomada el 2026-10-13, antes de cargar los datos en SQLite.

## CISA_ICS_ADV_Master.csv
| Columna | Uso |
|---|---|
| icsad_ID | Identificador único de la fila |
| Original_Release_Date | Antigüedad del aviso (H3) y tiempo hasta KEV |
| Last_Updated | Detectar avisos actualizados o duplicados |
| ICS-CERT_Number | Enlace al aviso original (texto para la IA) |
| ICS-CERT_Advisory_Title | Contexto para la IA |
| Vendor | Análisis por fabricante |
| CVE_Number | Clave de unión (hay que separar los CVE) |
| Cumulative_CVSS | Regla tradicional CVSS >= 9 |
| CVSS_Severity | Comprobar coherencia con el número |
| Critical_Infrastructure_Sector | Resultados por sector |

Descartadas: Year, Product, Products_Affected, CWE_Number, Product_Distribution, Company_Headquarters, License (se cita en el README).

## known_exploited_vulnerabilities.csv
| Columna | Uso |
|---|---|
| cveID | Clave de unión |
| vendorProject | Comprobar que la unión es correcta |
| product | Comprobar que la unión es correcta |
| dateAdded | Fecha de explotación confirmada |
| knownRansomwareCampaignUse | Riesgo de ransomware |

Descartadas: vulnerabilityName, shortDescription, requiredAction, dueDate, forensicTriage, notes, cwes.

## epss_scores-2026-10-12.csv
| Columna | Uso |
|---|---|
| cve | Clave de unión |
| epss | Probabilidad de explotación (0 a 1) |
| percentile | Posición respecto a todas las vulnerabilidades |

## Problemas detectados (antes de cargar)
1. ICS: CVE_Number tiene varios CVE por fila separados por coma. Hay que crear una tabla con una fila por aviso-CVE.
2. ICS: fechas en formato mes/día/año (10/8/2026).
3. ICS: Critical_Infrastructure_Sector tiene varios sectores por celda separados por ";".
4. EPSS: la primera línea es un comentario (#model_version...), no datos.
5. KEV: caracteres raros (CISAâ€™s) por codificación; cargar como UTF-8.
6. KEV: vulnerabilityName empieza con un espacio sobrante (columna descartada, no afecta).

## Decisiones (2026-10-13)
- **KEV `product` descartada.** La unión es por CVE; `Vendor` (ICS) vs `vendorProject` (KEV) basta para comprobarla.
- **Sector = análisis secundario y descriptivo**, sobre todos los avisos (no sobre la muestra). Ejemplo: % de CVE con CVSS ≥ 9 en KEV, por sector. KEV no dice dónde hubo ataques.
- **`dateAdded`** = fecha en que CISA añadió el CVE al catálogo, no la fecha en que empezó la explotación. Decirlo así en el README.
- **Fecha de corte en KEV:** `WHERE dateAdded <= '2026-10-12'`. Funciona porque el formato AAAA-MM-DD se ordena bien como texto.
- **Avisos repetidos (2026-10-16):** 40 avisos aparecen en varias filas porque afectan a varios fabricantes (una fila por fabricante), no por Updates A/B. Fecha, título y CVSS son iguales; algunos tienen CVE distintos por fabricante. Decisión:
  - Tabla **aviso–CVE**: separar los CVE de todas las filas y quitar pares (aviso, CVE) repetidos. Así no se pierde ningún CVE.
  - Tabla **aviso**: 1 fila por aviso; CVSS único; fabricantes juntos en una lista.
  - Para la antigüedad (H3), usar siempre `Original_Release_Date`.
- **Unidad de análisis:** `Cumulative_CVSS` es un valor por aviso (probablemente el máximo), no por CVE. La regla CVSS ≥ 9 y la IA se evalúan **por aviso**. Un aviso cuenta como "en KEV" si alguno de sus CVE está en KEV.
- **Avisos sin CVE:** se excluyen, pero se cuentan y se anotan en `cleaning_log.md`.

## Pendiente
- [ ] El CSV de ICS no tiene el texto completo del aviso, solo el título. Decidir de dónde sale el texto para la IA.
- [ ] Comprobar qué significa exactamente Cumulative_CVSS (¿máximo del aviso?) y si mezcla CVSS v3 y v4.
