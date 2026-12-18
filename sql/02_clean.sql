-- 02_clean.sql
-- Limpieza: crea tablas limpias a partir de las tablas raw.
-- Base de datos: data/ics_project.db (SQLite, DB Browser).
-- Cada cambio se anota en cleaning_log.md.

---------------------------------------------------------------
-- 1. KEV limpia: CVE añadidos hasta la fecha de corte (2026-10-12)
---------------------------------------------------------------
CREATE TABLE kev AS
SELECT cveID,
       vendorProject,
       dateAdded,
       knownRansomwareCampaignUse
FROM kev_raw
WHERE dateAdded <= '2026-10-12';

---------------------------------------------------------------
-- 2. EPSS limpia: sin las 2 filas basura, columnas con nombre y numéricas
---------------------------------------------------------------
CREATE TABLE epss AS
SELECT field1                     AS cve,
       CAST(field2 AS REAL)       AS epss,
       CAST(field3 AS REAL)       AS percentile
FROM epss_raw
WHERE field1 LIKE 'CVE-%';

---------------------------------------------------------------
-- 3. ICS limpia: 1 fila por aviso y fabricante (como en raw)
--    - Quita los avisos sin CVE (CVE-NA y SeeSSB-439005).
--    - CVSS a número; NULL si no es un número.
--    - Fechas de M/D/AAAA a AAAA-MM-DD.
--    - Nombres de columna sin guiones.
---------------------------------------------------------------
CREATE TABLE ics AS
WITH partes AS (
    SELECT *,
           -- Posición de la primera "/" en cada fecha
           instr(Original_Release_Date, '/') AS r1,
           instr(Last_Updated, '/')          AS u1,
           -- Lo que queda después de la primera "/": "D/AAAA"
           substr(Original_Release_Date, instr(Original_Release_Date, '/') + 1) AS r_resto,
           substr(Last_Updated, instr(Last_Updated, '/') + 1)                   AS u_resto
    FROM ics_raw
    WHERE CVE_Number LIKE '%CVE-%'       -- quita SeeSSB-439005
      AND CVE_Number NOT LIKE '%CVE-NA%' -- quita CVE-NA
)
SELECT CAST(icsad_ID AS INTEGER) AS icsad_id,
       -- Fecha = año || '-' || mes con 2 cifras || '-' || día con 2 cifras
       substr(r_resto, instr(r_resto, '/') + 1)                                        -- año
         || '-' || printf('%02d', CAST(substr(Original_Release_Date, 1, r1 - 1) AS INTEGER)) -- mes
         || '-' || printf('%02d', CAST(substr(r_resto, 1, instr(r_resto, '/') - 1) AS INTEGER)) -- día
         AS release_date,
       substr(u_resto, instr(u_resto, '/') + 1)
         || '-' || printf('%02d', CAST(substr(Last_Updated, 1, u1 - 1) AS INTEGER))
         || '-' || printf('%02d', CAST(substr(u_resto, 1, instr(u_resto, '/') - 1) AS INTEGER))
         AS last_updated,
       "ICS-CERT_Number"          AS advisory_number,
       "ICS-CERT_Advisory_Title"  AS title,
       Vendor                     AS vendor,
       CVE_Number                 AS cve_list,
       -- GLOB '[0-9]*' = empieza por un número. Si no (Not Assigned), NULL.
       CASE WHEN Cumulative_CVSS GLOB '[0-9]*'
            THEN CAST(Cumulative_CVSS AS REAL)
            ELSE NULL
       END                        AS cvss,
       CVSS_Severity              AS cvss_severity,
       Critical_Infrastructure_Sector AS sector
FROM partes;

---------------------------------------------------------------
-- 4. ICS_CVE: 1 fila por cada par (aviso, CVE)
--    Separa la lista "CVE-1, CVE-2, CVE-3" en filas.
--    DISTINCT quita los pares repetidos de los avisos con varios fabricantes.
---------------------------------------------------------------
CREATE TABLE ics_cve AS
WITH RECURSIVE separar(advisory_number, cve, resto) AS (
    -- Punto de partida: la lista entera, con una coma al final
    SELECT advisory_number,
           '',
           cve_list || ','
    FROM ics
    UNION ALL
    -- Cada vuelta: corta el primer CVE (hasta la coma) y guarda el resto
    SELECT advisory_number,
           trim(substr(resto, 1, instr(resto, ',') - 1), ' ' || char(10) || char(13)),
           substr(resto, instr(resto, ',') + 1)
    FROM separar
    WHERE resto <> ''
)
SELECT DISTINCT advisory_number,
                cve
FROM separar
WHERE cve <> '';
-- 5. Corregir errata de CISA: CVE-2024 21916 → CVE-2024-21916
UPDATE ics_cve
SET cve = 'CVE-2024-21916'
WHERE cve = 'CVE-2024 21916';

-- 6. Corregir errata de CISA en ICSA-14-051-04: CVE-2013-521 → CVE-2013-5211
--    Detectada por la regla V2 de 05_data_quality.sql (2026-12-18).
--    El aviso es "NTP Reflection Attack" (monlist, NTP 4.2.7p25 y anteriores): es CVE-2013-5211.
UPDATE ics_cve
SET cve = 'CVE-2013-5211'
WHERE cve = 'CVE-2013-521';