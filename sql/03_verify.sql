-- 03_verify.sql
-- Parte 1: H4 y comparación CVSS ≥ 9 vs EPSS vs KEV (sin IA).
-- Base de datos: data/ics_project.db (SQLite, DB Browser).
-- Fecha de corte: 2026-10-12 (KEV filtrado y EPSS del mismo día).

---------------------------------------------------------------
-- 1. Tabla aviso: 1 fila por aviso, con su CVSS, KEV y EPSS
--    - Un aviso está "en KEV" si al menos uno de sus CVE está en KEV.
--    - epss_max = EPSS más alto entre los CVE del aviso.
--    - LEFT JOIN: los CVE que no están en KEV o en EPSS se quedan
--      (con NULL), no desaparecen.
---------------------------------------------------------------
CREATE TABLE aviso AS
WITH base AS (
    -- ics tiene 1 fila por aviso y fabricante: se agrupa por aviso
    SELECT advisory_number,
           MIN(release_date)               AS release_date,
           MAX(title)                      AS title,
           group_concat(DISTINCT vendor)   AS vendors,
           MAX(cvss)                       AS cvss
    FROM ics
    GROUP BY advisory_number
),
cves AS (
    SELECT c.advisory_number,
           COUNT(*)                                       AS n_cve,
           COUNT(k.cveID)                                 AS n_cve_kev,
           MIN(k.dateAdded)                               AS first_kev_date,
           MAX(k.knownRansomwareCampaignUse = 'Known')    AS ransomware,
           MAX(e.epss)                                    AS epss_max,
           SUM(CASE WHEN e.cve IS NULL THEN 1 ELSE 0 END) AS n_cve_sin_epss
    FROM ics_cve AS c
    LEFT JOIN kev  AS k ON k.cveID = c.cve
    LEFT JOIN epss AS e ON e.cve   = c.cve
    GROUP BY c.advisory_number
)
SELECT b.advisory_number,
       b.release_date,
       b.title,
       b.vendors,
       b.cvss,
       cv.n_cve,
       cv.n_cve_kev,
       CASE WHEN cv.n_cve_kev > 0 THEN 1 ELSE 0 END AS en_kev,
       cv.first_kev_date,
       cv.ransomware,
       cv.epss_max,
       cv.n_cve_sin_epss
FROM base AS b
JOIN cves AS cv ON cv.advisory_number = b.advisory_number;

-- Control de aviso
SELECT COUNT(*)                                          AS avisos,
       SUM(en_kev)                                       AS avisos_en_kev,
       SUM(CASE WHEN cvss IS NULL THEN 1 ELSE 0 END)     AS sin_cvss,
       SUM(CASE WHEN epss_max IS NULL THEN 1 ELSE 0 END) AS sin_epss,
       SUM(n_cve)                                        AS total_pares_cve
FROM aviso;

---------------------------------------------------------------
-- 2. H4: de los avisos con CVSS >= 9, ¿cuántos están en KEV?
---------------------------------------------------------------
SELECT COUNT(*)                                AS avisos_cvss_9,
       SUM(en_kev)                             AS en_kev,
       ROUND(100.0 * SUM(en_kev) / COUNT(*), 1) AS pct_en_kev
FROM aviso
WHERE cvss >= 9;

---------------------------------------------------------------
-- 3. Comparación de reglas frente a KEV (mismos avisos: con CVSS)
--    - aciertos             = la regla dice parchear y está en KEV
--    - paradas_innecesarias = la regla dice parchear y NO está en KEV
--    - riesgo_escapado      = la regla NO dice parchear y SÍ está en KEV
--    - precision_pct        = de lo que manda parchear, % que está en KEV
--    - cobertura_kev_pct    = de lo que está en KEV, % que la regla detecta
---------------------------------------------------------------
WITH reglas AS (
    SELECT 'CVSS >= 9'  AS regla,
           CASE WHEN cvss >= 9 THEN 1 ELSE 0 END AS parchear,
           en_kev
    FROM aviso
    WHERE cvss IS NOT NULL
    UNION ALL
    SELECT 'EPSS >= 0.1',
           CASE WHEN epss_max >= 0.1 THEN 1 ELSE 0 END,
           en_kev
    FROM aviso
    WHERE cvss IS NOT NULL
)
SELECT regla,
       SUM(parchear)                                                AS avisos_a_parchear,
       SUM(parchear * en_kev)                                       AS aciertos,
       SUM(parchear * (1 - en_kev))                                 AS paradas_innecesarias,
       SUM((1 - parchear) * en_kev)                                 AS riesgo_escapado,
       ROUND(100.0 * SUM(parchear * en_kev) / SUM(parchear), 1)     AS precision_pct,
       ROUND(100.0 * SUM(parchear * en_kev) / SUM(en_kev), 1)       AS cobertura_kev_pct
FROM reglas
GROUP BY regla;

---------------------------------------------------------------
-- 4. Avisos y avisos en KEV por año (para el reparto antiguo/reciente, H3)
---------------------------------------------------------------
SELECT substr(release_date, 1, 4) AS anio,      -- los 4 primeros caracteres = año
       COUNT(*)                   AS avisos,     -- total de avisos de ese año
       SUM(en_kev)                AS avisos_kev  -- en_kev es 1 o 0: la suma = cuántos en KEV
FROM aviso
GROUP BY anio
ORDER BY anio;

---------------------------------------------------------------
-- 5. Reparto antiguo / reciente (corte común de los dos modelos)
--    - antiguo  = publicado antes de 2025-12-01
--    - reciente = publicado desde 2026-02-01
--    - dic 2025 – ene 2026 queda fuera (no está claro si los modelos lo vieron)
---------------------------------------------------------------
SELECT CASE
           WHEN release_date <  '2025-12-01' THEN 'antiguo'
           WHEN release_date >= '2026-02-01' THEN 'reciente'
           ELSE 'fuera'
       END         AS periodo,
       COUNT(*)    AS avisos,
       SUM(en_kev) AS avisos_kev
FROM aviso
GROUP BY periodo
ORDER BY periodo;