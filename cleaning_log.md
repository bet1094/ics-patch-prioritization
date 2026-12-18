# Registro de limpieza

Cada hallazgo y cada cambio en los datos, en orden. Fechas en formato AAAA-MM-DD.

## 1. Carga (2026-10-15)
| Tabla | Filas | Nota |
|---|---|---|
| ics_raw | 4.067 | Un aviso por fila y fabricante. |
| kev_raw | 1.739 | Un CVE por fila. |
| epss_raw | 385.989 | 385.987 CVE + 2 filas que no son datos (comentario `#model_version` y cabecera). Columnas `field1`–`field3`. |

## 2. Exploración (2026-10-16)
| # | Tabla | Comprobación | Resultado | Decisión |
|---|---|---|---|---|
| 1 | kev_raw | ¿CVE repetidos? | 1.739 filas = 1.739 CVE distintos. | Ninguna. |
| 2 | ics_raw | ¿Avisos repetidos? | 4.067 filas, 4.024 avisos distintos (43 filas de más en 40 avisos; uno aparece 5 veces). | Ver fila 3. |
| 3 | ics_raw | ¿Por qué se repiten? | Cambia `Vendor`: un aviso por varios fabricantes. Fecha, título y CVSS iguales. En algunos avisos, los CVE cambian según el fabricante. No hay Updates A/B repetidos. | No borrar filas. Separar CVE de todas las filas y quitar pares (aviso, CVE) repetidos. |
| 4 | ics_raw | ¿Avisos sin CVE? | 0 nulos o vacíos. Pero 28 filas sin CVE real: 27 con `CVE-NA` (sobre todo avisos antiguos) y 1 con `SeeSSB-439005` (ICSA-22-104-13, Siemens SIMATIC S7-1500, CVSS 9.8). Corrección: la primera consulta (`NOT LIKE '%CVE-%'`) no detectaba `CVE-NA`. | Excluir: no se pueden unir con KEV ni con EPSS. |
| 5 | ics_raw | ¿`Cumulative_CVSS` es numérico? | Se importó como texto. Como texto, `'10.0'` < `'9'`: la regla ≥ 9 excluiría los 10.0. `CAST` convierte el texto no numérico en 0 sin avisar. | Convertir a número (REAL) en la limpieza. |
| 6 | ics_raw | ¿CVSS sin valor? | 21 filas: `Not Applicable` (20) y `Not Assigned` (1, ICSA-22-154-01, Dominion Voting Systems). Muchas coinciden con las filas `CVE-NA` del hallazgo 4. | Poner NULL (no 0). Excluir de la muestra: sin CVSS no se puede comparar con la regla CVSS ≥ 9. Pendiente: contar el total excluido sin contar dos veces las filas que están en los hallazgos 4 y 6. |
| 7 | ics_raw | ¿Formato de fechas? | Todas mes/día/año (`M/D/AAAA`). 0 fechas con el primer número > 12. Confirmado con el número de aviso: ICSA-10-214-01 = día 214 de 2010 = `8/2/2010` (2 de agosto). | Convertir a `AAAA-MM-DD` en la limpieza. |
| 8 | epss_raw | ¿Repetidos, filas basura, rango? | 385.989 filas = 385.989 valores distintos. 2 filas no son CVE (comentario y cabecera). EPSS entre 0,00049 y 0,999999. El mínimo salía 0 por las 2 filas basura (`CAST` de texto = 0). | Quitar las 2 filas. Renombrar `field1-3` a `cve`, `epss`, `percentile`. Convertir epss y percentile a REAL. |

## 3. Limpieza (2026-10-31)
Consultas en `sql/02_clean.sql`.

| # | Tabla nueva | Cambio | Filas antes → después | Nota |
|---|---|---|---|---|
| 1 | kev | 4 columnas (`cveID`, `vendorProject`, `dateAdded`, `knownRansomwareCampaignUse`). Filtro `dateAdded <= '2026-10-12'`. | 1.739 → 1.739 | No se quitó ninguna fila: el último `dateAdded` es 2026-10-08. El filtro se mantiene para que el análisis se pueda repetir. |
| 2 | epss | Quitar las 2 filas que no son CVE (`field1 LIKE 'CVE-%'`). Renombrar `field1-3` a `cve`, `epss`, `percentile`. `epss` y `percentile` a REAL. | 385.989 → 385.987 | Coincide con el número de CVE del archivo. |
| 3 | ics | Quitar 28 filas sin CVE (27 `CVE-NA` + 1 `SeeSSB-439005`). CVSS a REAL (NULL si no es número). Fechas `M/D/AAAA` → `AAAA-MM-DD`. Columnas renombradas sin guiones. | 4.067 → 4.039 | Las 20 filas con CVSS `Not Applicable` eran todas `CVE-NA`: se fueron con ellas. Queda 1 CVSS NULL (Dominion, `Not Assigned`). Control: 0 fechas mal; fechas de 2010-03-11 a 2026-10-08; CVSS de 1.2 a 10.0. |
| 4 | ics_cve | Separar `cve_list` en 1 fila por par (aviso, CVE) con `WITH RECURSIVE`. `DISTINCT` quita los pares repetidos de avisos con varios fabricantes. | 4.039 filas de ics → 13.910 pares | 3.996 avisos, 12.138 CVE distintos. |
| 5 | ics_cve | Errata de CISA en ICSA-24-030-05: `CVE-2024 21916` → `CVE-2024-21916` (`UPDATE`, 1 fila). | 13.910 → 13.910 | El CVE corregido está en EPSS (0,00648) y no en KEV. Control: 0 CVE mal formados. |
| 6 | aviso | 1 fila por aviso: CVSS, en_kev (algún CVE en KEV), epss_max, fecha del primer KEV, ransomware. `LEFT JOIN` con kev y epss (`sql/03_verify.sql`). | 13.910 pares → 3.996 avisos | 114 avisos en KEV. 1 sin CVSS (Dominion). 8 avisos sin ningún CVE en EPSS: para la regla EPSS cuentan como "no parchear". |
| 7 | ics_cve, aviso | (2026-12-18) Errata de CISA en ICSA-14-051-04 ("NTP Reflection Attack"): `CVE-2013-521` → `CVE-2013-5211` (`UPDATE`, 1 fila). Detectada por la regla V2 de calidad (`sql/05_data_quality.sql`); la comprobación de la fila 5 no la vio porque solo buscaba espacios. Tabla `aviso` recreada. | 13.910 → 13.910 pares | CVE-2013-5211: EPSS 0,97549, no está en KEV. Cascada en las reglas de calidad: V2 1 → 0, C2 (CVE sin EPSS) 59 → 58, C3 (avisos sin EPSS) 8 → 7. **Regla EPSS ≥ 0,1: 500 → 501 a parchear, 397 → 398 sin explotación confirmada** (precisión 20,6 % y cobertura 90,4 % no cambian). CVSS ≥ 9 y H4 no cambian. La muestra no incluye este aviso. |

## 5. Capa de calidad del dato (2026-12-17 / 18)
Consultas en `sql/05_data_quality.sql` (migración del esquema en `sql/05a_migrate_dq.sql`).
Tablas: `dq_rules` (catálogo versionado), `dq_results` (histórico, solo añadir), vistas `v_dq_run` y `v_scorecard`.

| # | Qué | Resultado | Nota |
|---|---|---|---|
| 1 | Catálogo | 20 reglas activas (4 unicidad, 4 completitud, 6 validez, 5 consistencia, 1 exactitud) + K3 v1 histórica | Umbrales fijados antes de ejecutar. C2 (CVE sin EPSS) sin umbral: monitorización. |
| 2 | Primera validación | V2 falla (1 fila) y K3 v1 falla (102 filas, 2,53 %) | V2 → errata `CVE-2013-521` (ver sección 3, fila 7). |
| 3 | Diagnóstico K3 | 92 filas "High" con CVSS ≥ 9 de 2010-2014: correctas en CVSS v2. 10 filas "High" con CVSS 5,3-6,5 (10 avisos, jul-ago 2021): defecto de la fuente. | La fuente no trae la versión de CVSS. K3 v2: bandas v2 antes de 2015-06-10 (publicación de CVSS v3.0), aproximación declarada. 15 "Critical" de 2012-2015 quedan como frontera borrosa; `last_updated` no lo explica (hipótesis probada y descartada). No se corrige el texto: los análisis usan el número `cvss`. |
| 4 | Resultado final | 19/19 reglas con umbral pasan (100 % en las 5 dimensiones). K3 v2: 25 fallos (0,62 %). C2: 58 CVE sin EPSS (0,42 %). | 3 ejecuciones en `dq_results` (2026-12-18), todas 20 reglas / 19 pasan. |
| 5 | Límite | Exactitud solo tiene una regla heurística (E1: año del número de aviso). | Medir exactitud exige una fuente externa de referencia. |

## 4. Muestra y textos para la IA (2026-11-18)
| # | Qué | Resultado | Nota |
|---|---|---|---|
| 1 | Reparto por periodo (`sql/03_verify.sql`, consulta 5) | antiguo 3.536 (95 KEV), fuera 73 (2 KEV), reciente 387 (17 KEV) | Suma 3.996 / 114. |
| 2 | Muestra `muestra` (`sql/04_sample.sql`, semilla 20261012) | 17 KEV rec + 33 KEV ant + 25 no KEV rec + 25 no KEV ant = 100 | Sin el aviso sin CVSS. Exportada a `data/clean/muestra.csv`. 2 avisos sin EPSS (ICSA-25-219-02, ICSA-26-209-02). |
| 3 | Textos de CISA (`scripts/fetch_advisories.js`) | 100/100 descargados (HTTP 200) | Sin mitigaciones. 22 avisos con líneas quitadas por dar pistas de explotación (detalle en `_log.csv`). |
| 4 | Avisos > 30.000 caracteres | 5 compactados (solo CVE + CVSS en vulnerabilidades) | ICSA-23-166-11, ICSA-26-209-04, ICSA-26-043-06, ICSA-26-134-10, ICSA-26-076-01. Máximo final: 44.876 caracteres. |
| 5 | Hallazgo | Varios avisos KEV recientes son "paraguas" de Siemens/ABB/B&R con cientos de CVE de terceros (Linux, MongoDB…). | Con tantos CVE, es más probable que alguno esté en KEV. El CVE explotado no siempre es del producto industrial. Tenerlo en cuenta al interpretar. |
