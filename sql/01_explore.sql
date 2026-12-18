-- 01_explore.sql
-- Exploración de las tablas raw (2026-10-16).
-- Base de datos: data/ics_project.db (SQLite, DB Browser).
-- Los resultados y decisiones están en cleaning_log.md.

---------------------------------------------------------------
-- 0. Nombres y tipos de columnas
---------------------------------------------------------------
PRAGMA table_info(ics_raw);

---------------------------------------------------------------
-- 1. KEV: ¿hay CVE repetidos?
-- Resultado: 1.739 filas = 1.739 CVE distintos.
---------------------------------------------------------------
SELECT COUNT(*)              AS filas,
       COUNT(DISTINCT cveID) AS cve_distintos
FROM kev_raw;

---------------------------------------------------------------
-- 2. ICS: ¿hay avisos repetidos?
-- Resultado: 4.067 filas, 4.024 avisos distintos.
---------------------------------------------------------------
SELECT COUNT(*)                          AS filas,
       COUNT(DISTINCT "ICS-CERT_Number") AS avisos_distintos
FROM ics_raw;

-- ¿Qué avisos aparecen más de una vez?
-- Resultado: 40 avisos (uno aparece 5 veces, el resto 2).
SELECT "ICS-CERT_Number",
       COUNT(*) AS veces
FROM ics_raw
GROUP BY "ICS-CERT_Number"
HAVING COUNT(*) > 1
ORDER BY veces DESC;

-- Filas del aviso que más se repite.
SELECT *
FROM ics_raw
WHERE "ICS-CERT_Number" = (
    SELECT "ICS-CERT_Number"
    FROM ics_raw
    GROUP BY "ICS-CERT_Number"
    ORDER BY COUNT(*) DESC
    LIMIT 1
);

-- 3. ¿Los repetidos se deben solo al fabricante?
-- Resultado: cambia Vendor; CVSS igual; en algunos avisos cambia la lista de CVE.
SELECT "ICS-CERT_Number",
       COUNT(*)                        AS veces,
       COUNT(DISTINCT Vendor)          AS fabricantes,
       COUNT(DISTINCT CVE_Number)      AS listas_cve,
       COUNT(DISTINCT Cumulative_CVSS) AS valores_cvss
FROM ics_raw
GROUP BY "ICS-CERT_Number"
HAVING COUNT(*) > 1
ORDER BY veces DESC;

---------------------------------------------------------------
-- 4. ICS: avisos sin CVE
---------------------------------------------------------------
-- Nulos o vacíos. Resultado: 0.
SELECT COUNT(*) AS filas_sin_cve
FROM ics_raw
WHERE CVE_Number IS NULL
   OR CVE_Number = '';

-- Textos que no contienen "CVE-". Resultado: 1 (SeeSSB-439005).
SELECT CVE_Number,
       COUNT(*) AS filas
FROM ics_raw
WHERE CVE_Number NOT LIKE '%CVE-%'
GROUP BY CVE_Number
ORDER BY filas DESC;

SELECT "ICS-CERT_Number", Original_Release_Date, Vendor
FROM ics_raw
WHERE CVE_Number NOT LIKE '%CVE-%';

-- "CVE-NA" contiene "CVE-" y la consulta anterior no lo detecta. Resultado: 27.
SELECT COUNT(*) AS filas_cve_na
FROM ics_raw
WHERE CVE_Number LIKE '%CVE-NA%';

---------------------------------------------------------------
-- 5. ICS: CVSS como texto y como número
-- Resultado: min_texto 1.2, max_texto texto no numérico,
--            min_numero 0.0 (texto convertido a 0), max_numero 10.0.
---------------------------------------------------------------
SELECT MIN(Cumulative_CVSS)               AS min_texto,
       MAX(Cumulative_CVSS)               AS max_texto,
       MIN(CAST(Cumulative_CVSS AS REAL)) AS min_numero,
       MAX(CAST(Cumulative_CVSS AS REAL)) AS max_numero
FROM ics_raw;

-- 6. Valores de CVSS que no son números.
-- Resultado: Not Applicable (20), Not Assigned (1).
SELECT Cumulative_CVSS,
       COUNT(*) AS filas
FROM ics_raw
WHERE CAST(Cumulative_CVSS AS REAL) = 0
GROUP BY Cumulative_CVSS
ORDER BY filas DESC;

---------------------------------------------------------------
-- 7. ICS: formato de fechas
---------------------------------------------------------------
SELECT icsad_ID, Original_Release_Date, Last_Updated, Year
FROM ics_raw
ORDER BY CAST(icsad_ID AS INTEGER)
LIMIT 5;

-- ¿Alguna fecha con el primer número > 12 (sería día/mes)? Resultado: 0.
SELECT COUNT(*) AS fechas_dia_mes
FROM ics_raw
WHERE CAST(substr(Original_Release_Date, 1, instr(Original_Release_Date, '/') - 1) AS INTEGER) > 12;

---------------------------------------------------------------
-- 8. EPSS: repetidos, filas basura y rango
-- Resultado: 385.989 filas = 385.989 distintos; 2 filas no CVE;
--            epss máx 0.999999.
---------------------------------------------------------------
SELECT COUNT(*)                                                 AS filas,
       COUNT(DISTINCT field1)                                   AS cve_distintos,
       SUM(CASE WHEN field1 NOT LIKE 'CVE-%' THEN 1 ELSE 0 END) AS filas_no_cve,
       MIN(CAST(field2 AS REAL))                                AS epss_min,
       MAX(CAST(field2 AS REAL))                                AS epss_max
FROM epss_raw;

-- Mínimo real, sin las filas basura. Resultado: 0.00049.
SELECT MIN(CAST(field2 AS REAL)) AS epss_min
FROM epss_raw
WHERE field1 LIKE 'CVE-%';
