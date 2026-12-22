-- 07_prospective_check.sql
-- ¿EPSS anticipa la explotación, o solo la refleja?
-- La comparación principal usa el EPSS del mismo día que el corte de KEV (2026-10-12), así que EPSS
-- puede "conocer" ya la explotación. Aquí se usa el EPSS de un año antes (2025-10-12) y se mira
-- qué avisos entraron en KEV DESPUÉS de esa fecha.
--
-- Universo: avisos con CVSS numérico, publicados el 2025-10-12 o antes y que no estaban en KEV en
-- esa fecha (los que un equipo podía priorizar ese día).
-- Resultado: entrar en KEV entre el 2025-10-12 y el 2026-10-12.
-- Necesita la tabla epss_t0_raw (epss_scores-2025-10-12.csv.gz, cargada por scripts/build_db.py).

DROP TABLE IF EXISTS epss_t0;
CREATE TABLE epss_t0 AS
SELECT field1 AS cve, CAST(field2 AS REAL) AS epss
FROM epss_t0_raw
WHERE field1 LIKE 'CVE-%';          -- quita la línea de comentario y la cabecera

DROP TABLE IF EXISTS prospectivo;
CREATE TABLE prospectivo AS
WITH primera_kev AS (
    SELECT ic.advisory_number, MIN(k.dateAdded) AS fecha_kev
    FROM ics_cve ic JOIN kev k ON k.cveID = ic.cve
    GROUP BY ic.advisory_number
),
epss_previo AS (
    SELECT ic.advisory_number, MAX(e.epss) AS epss_t0
    FROM ics_cve ic LEFT JOIN epss_t0 e ON e.cve = ic.cve
    GROUP BY ic.advisory_number
)
SELECT a.advisory_number, a.cvss, p.epss_t0,
       CASE WHEN k.fecha_kev > '2025-10-12' THEN 1 ELSE 0 END AS entra_en_kev
FROM aviso a
LEFT JOIN primera_kev k USING (advisory_number)
LEFT JOIN epss_previo p USING (advisory_number)
WHERE a.cvss IS NOT NULL
  AND a.release_date <= '2025-10-12'
  AND (k.fecha_kev IS NULL OR k.fecha_kev > '2025-10-12');

-- Resumen: cuántos casos nuevos hay y cuántos detecta cada regla
SELECT COUNT(*)                                                     AS avisos,
       SUM(entra_en_kev)                                            AS entran_en_kev_despues,
       SUM(CASE WHEN cvss >= 9 THEN 1 ELSE 0 END)                   AS cvss9_parchea,
       SUM(CASE WHEN cvss >= 9 THEN entra_en_kev ELSE 0 END)        AS cvss9_acierta,
       SUM(CASE WHEN epss_t0 >= 0.1 THEN 1 ELSE 0 END)              AS epss01_parchea,
       SUM(CASE WHEN epss_t0 >= 0.1 THEN entra_en_kev ELSE 0 END)   AS epss01_acierta
FROM prospectivo;

-- Detalle de los casos que entraron en KEV después
SELECT advisory_number, cvss, ROUND(epss_t0, 4) AS epss_t0
FROM prospectivo WHERE entra_en_kev = 1 ORDER BY epss_t0 DESC;
