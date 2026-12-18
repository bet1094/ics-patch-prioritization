-- 05_data_quality.sql
-- Tarea 1: capa de calidad del dato.
-- Convierte las comprobaciones de cleaning_log.md en reglas formales.
-- Base de datos: data/ics_project.db (SQLite, DB Browser).
-- Fecha de corte: 2026-10-12.
--
-- CONTRATO de cada regla:
--   expresion_sql es un predicado de fila. Una fila FALLA si cumple:
--     SELECT COUNT(*) FROM <tabla_objetivo> WHERE <expresion_sql>
--   SQLite no ejecuta texto guardado en una tabla: cada regla se ejecuta
--   escrita a mano en los bloques 2 y 4, con la misma expresión.
--
-- Decisiones (revisión del 2026-12-17):
--   - NULL: una comparación con NULL da NULL y la fila NO cuenta como fallo.
--     Donde importa, se excluyen los NULL de forma explícita (IS NOT NULL)
--     porque las reglas de completitud (C1, C4) ya los cuentan.
--   - Unicidad: cuenta TODAS las filas de una clave repetida
--     (un par duplicado = 2 filas fallidas). Se usa IN (... HAVING COUNT(*) > 1)
--     en vez de EXISTS correlacionado: en epss (385.987 filas, sin índice)
--     el EXISTS haría ~1,5·10^11 comparaciones.
--   - NOT IN: la subconsulta filtra NULL; con un solo NULL dentro,
--     NOT IN devuelve NULL para todas las filas y nada fallaría.
--   - C2 sin umbral: no se sabía cuántos CVE de CISA faltan en EPSS y el
--     umbral no se fija después de ver el dato. Es regla de monitorización.
--   - Versionado: cada cambio de una regla crea una versión nueva
--     (version_regla) con su motivo; la anterior queda con activa = 0.
--     dq_results guarda la versión ejecutada, así se distingue
--     "mejoró el dato" de "cambió la regla".
--   - K3 v2 (2026-12-18), tras el diagnóstico de la v1:
--     * v1 (solo bandas v3): 102 fallos. 92 eran "High" con CVSS >= 9 de
--       2010-2014, correctos en CVSS v2 (que no tiene "Critical").
--     * La fuente NO trae la versión de CVSS (cabecera del CSV revisada).
--       v2 usa un corte por fecha externo: publicación de CVSS v3.0
--       (2015-06-10). Es una APROXIMACIÓN DECLARADA; por eso umbral 2 %, no 0 %.
--     * Frontera borrosa: 15 filas "Critical" (CVSS 9-10) publicadas entre
--       2012-09-19 y 2015-06-09. Probado: last_updated no lo explica
--       (de 65 avisos actualizados después del corte, 51 siguen en "High").
--     * 10 filas "High" con CVSS 5,3-6,5 (10 avisos, 2021-07-13 a 2021-08-17):
--       defecto de la fuente. No se corrige: los análisis usan el número cvss.
--     * Resultado v2: 25 fallos (0,62 %), pasa.
--   - Exactitud: una sola regla heurística (E1). Medir exactitud de verdad
--     exige una fuente externa de referencia, que no tenemos.
--   - El hallazgo de avisos "paraguas" (CVE de terceros en KEV) NO es un
--     defecto del dato: va como nota de análisis en el README, no aquí.

---------------------------------------------------------------
-- 1. Catálogo de reglas
--    Nunca se borra (dq_results depende de él). IF NOT EXISTS + ON CONFLICT
--    DO NOTHING en el bloque 3: el script se puede repetir sin duplicar.
--    Para CAMBIAR una regla: añadir una versión nueva y poner activa = 0
--    en la anterior. Editar el texto de una versión existente no tiene efecto.
---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dq_rules (
    regla_id        TEXT    NOT NULL,             -- U1, C2, V5...
    version_regla   INTEGER NOT NULL DEFAULT 1,   -- sube cada vez que cambia la regla
    activa          INTEGER NOT NULL DEFAULT 1,   -- 1 = versión vigente; 0 = histórica
    dimension       TEXT    NOT NULL,             -- completitud / validez / consistencia / unicidad / exactitud
    descripcion     TEXT    NOT NULL,
    tabla_objetivo  TEXT    NOT NULL,             -- una sola tabla real
    expresion_sql   TEXT    NOT NULL,             -- predicado de fila: TRUE = fila fallida
    umbral_pct      REAL,                         -- % máximo de filas fallidas; NULL = monitorización
    fecha_version   TEXT    NOT NULL DEFAULT '2026-12-17',
    motivo_cambio   TEXT,                         -- NULL en la versión 1
    PRIMARY KEY (regla_id, version_regla)
);

---------------------------------------------------------------
-- 2. Validación previa: ejecutar ANTES del INSERT.
--    Si alguna columna no existe, esta consulta da error y se corrige
--    la expresión antes de guardarla en el catálogo.
--    No inserta nada: solo cuenta filas evaluadas y fallidas.
--    Se guarda como vista (v_dq_run) para reutilizarla en el bloque 4.
---------------------------------------------------------------
DROP VIEW IF EXISTS v_dq_run;

CREATE VIEW v_dq_run AS
SELECT 'U1' AS regla, COUNT(*) AS evaluadas,
       SUM(advisory_number || '|' || cve IN (SELECT advisory_number || '|' || cve FROM ics_cve
                                             GROUP BY advisory_number, cve HAVING COUNT(*) > 1)) AS fallidas
FROM ics_cve
UNION ALL
SELECT 'U2', COUNT(*), SUM(cveID IN (SELECT cveID FROM kev GROUP BY cveID HAVING COUNT(*) > 1)) FROM kev
UNION ALL
SELECT 'U3', COUNT(*), SUM(cve IN (SELECT cve FROM epss GROUP BY cve HAVING COUNT(*) > 1)) FROM epss
UNION ALL
SELECT 'U4', COUNT(*), SUM(advisory_number IN (SELECT advisory_number FROM aviso
                                               GROUP BY advisory_number HAVING COUNT(*) > 1)) FROM aviso
UNION ALL
SELECT 'C1', COUNT(*), SUM(cvss IS NULL) FROM ics
UNION ALL
SELECT 'C2', COUNT(*), SUM(cve NOT IN (SELECT cve FROM epss WHERE cve IS NOT NULL)) FROM ics_cve
UNION ALL
SELECT 'C3', COUNT(*), SUM(epss_max IS NULL) FROM aviso
UNION ALL
SELECT 'C4', COUNT(*), SUM(release_date IS NULL OR release_date = '') FROM ics
UNION ALL
SELECT 'V1', COUNT(*), SUM(cvss IS NOT NULL AND (cvss < 0 OR cvss > 10)) FROM ics
UNION ALL
SELECT 'V2', COUNT(*), SUM(cve NOT GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*') FROM ics_cve
UNION ALL
SELECT 'V3', COUNT(*), SUM(cveID NOT GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*') FROM kev
UNION ALL
SELECT 'V4', COUNT(*), SUM(epss < 0 OR epss > 1 OR percentile < 0 OR percentile > 1) FROM epss
UNION ALL
SELECT 'V5', COUNT(*), SUM(release_date IS NOT NULL AND release_date <> ''
                           AND (release_date NOT GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
                                OR release_date < '2010-01-01' OR release_date > '2026-10-12')) FROM ics
UNION ALL
SELECT 'V6', COUNT(*), SUM(dateAdded > '2026-10-12') FROM kev
UNION ALL
SELECT 'K1', COUNT(*), SUM(last_updated IS NOT NULL AND release_date IS NOT NULL
                           AND last_updated < release_date) FROM ics
UNION ALL
SELECT 'K2', COUNT(*), SUM(advisory_number IN (SELECT advisory_number FROM ics
                                               GROUP BY advisory_number HAVING COUNT(DISTINCT cvss) > 1)) FROM ics
UNION ALL
SELECT 'K3', COUNT(*), SUM(cvss IS NOT NULL AND cvss_severity IS NOT NULL
                           AND lower(trim(cvss_severity)) <> CASE WHEN cvss >= 9 AND release_date >= '2015-06-10' THEN 'critical'
                                                                  WHEN cvss >= 7 THEN 'high'
                                                                  WHEN cvss >= 4 THEN 'medium'
                                                                  ELSE 'low' END) FROM ics
UNION ALL
SELECT 'K4', COUNT(*), SUM(en_kev <> EXISTS (SELECT 1 FROM ics_cve c JOIN kev k ON k.cveID = c.cve
                                             WHERE c.advisory_number = aviso.advisory_number)) FROM aviso
UNION ALL
SELECT 'K5', COUNT(*), SUM(advisory_number NOT IN (SELECT advisory_number FROM ics
                                                   WHERE advisory_number IS NOT NULL)) FROM ics_cve
UNION ALL
SELECT 'E1', COUNT(*), SUM(release_date IS NOT NULL AND (
                           (advisory_number GLOB 'ICSA-[0-9][0-9]-*'  AND substr(advisory_number, 6, 2) <> substr(release_date, 3, 2))
                        OR (advisory_number GLOB 'ICSMA-[0-9][0-9]-*' AND substr(advisory_number, 7, 2) <> substr(release_date, 3, 2)))) FROM ics;

---------------------------------------------------------------
-- 3. Reglas (catálogo revisado el 2026-12-17)
--    Mismas expresiones que el bloque 2. Comillas dentro del texto: '' = '
---------------------------------------------------------------
INSERT INTO dq_rules (regla_id, dimension, descripcion, tabla_objetivo, expresion_sql, umbral_pct) VALUES
('U1', 'unicidad',     'Pares (aviso, CVE) duplicados. Cuenta todas las filas del par.', 'ics_cve',
 'advisory_number || ''|'' || cve IN (SELECT advisory_number || ''|'' || cve FROM ics_cve GROUP BY advisory_number, cve HAVING COUNT(*) > 1)', 0),
('U2', 'unicidad',     'cveID repetido en KEV',                                    'kev',
 'cveID IN (SELECT cveID FROM kev GROUP BY cveID HAVING COUNT(*) > 1)', 0),
('U3', 'unicidad',     'CVE repetido en EPSS',                                     'epss',
 'cve IN (SELECT cve FROM epss GROUP BY cve HAVING COUNT(*) > 1)', 0),
('U4', 'unicidad',     'Aviso repetido en la tabla aviso',                         'aviso',
 'advisory_number IN (SELECT advisory_number FROM aviso GROUP BY advisory_number HAVING COUNT(*) > 1)', 0),
('C1', 'completitud',  'Aviso-fabricante sin CVSS',                                'ics',
 'cvss IS NULL', 0.1),
('C2', 'completitud',  'CVE de CISA sin puntuación EPSS (reconciliación CISA-EPSS). Monitorización.', 'ics_cve',
 'cve NOT IN (SELECT cve FROM epss WHERE cve IS NOT NULL)', NULL),
('C3', 'completitud',  'Aviso sin ningún CVE con EPSS',                            'aviso',
 'epss_max IS NULL', 0.5),
('C4', 'completitud',  'Fecha de publicación nula o vacía',                        'ics',
 'release_date IS NULL OR release_date = ''''', 0),
('V1', 'validez',      'CVSS fuera del rango 0-10 (los NULL los cuenta C1)',       'ics',
 'cvss IS NOT NULL AND (cvss < 0 OR cvss > 10)', 0),
('V2', 'validez',      'Formato de CVE inválido en avisos CISA',                   'ics_cve',
 'cve NOT GLOB ''CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*''', 0),
('V3', 'validez',      'Formato de cveID inválido en KEV',                         'kev',
 'cveID NOT GLOB ''CVE-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]*''', 0),
('V4', 'validez',      'EPSS o percentil fuera de 0-1',                            'epss',
 'epss < 0 OR epss > 1 OR percentile < 0 OR percentile > 1', 0),
('V5', 'validez',      'Fecha sin formato AAAA-MM-DD o fuera de 2010-01-01 a 2026-10-12 (las vacías las cuenta C4)', 'ics',
 'release_date IS NOT NULL AND release_date <> '''' AND (release_date NOT GLOB ''[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'' OR release_date < ''2010-01-01'' OR release_date > ''2026-10-12'')', 0),
('V6', 'validez',      'CVE añadido a KEV después de la fecha de corte',           'kev',
 'dateAdded > ''2026-10-12''', 0),
('K1', 'consistencia', 'Última actualización anterior a la publicación (sin NULL)', 'ics',
 'last_updated IS NOT NULL AND release_date IS NOT NULL AND last_updated < release_date', 0),
('K2', 'consistencia', 'Mismo aviso con distinto CVSS según el fabricante',        'ics',
 'advisory_number IN (SELECT advisory_number FROM ics GROUP BY advisory_number HAVING COUNT(DISTINCT cvss) > 1)', 0),
('K4', 'consistencia', 'en_kev no coincide al recalcularlo desde ics_cve y kev',   'aviso',
 'en_kev <> EXISTS (SELECT 1 FROM ics_cve c JOIN kev k ON k.cveID = c.cve WHERE c.advisory_number = aviso.advisory_number)', 0),
('K5', 'consistencia', 'Integridad referencial: aviso de ics_cve que no existe en ics', 'ics_cve',
 'advisory_number NOT IN (SELECT advisory_number FROM ics WHERE advisory_number IS NOT NULL)', 0),
('E1', 'exactitud',    'Año del número de aviso (ICSA-AA / ICSMA-AA) distinto del año de publicación. Otros formatos no se evalúan.', 'ics',
 'release_date IS NOT NULL AND ((advisory_number GLOB ''ICSA-[0-9][0-9]-*'' AND substr(advisory_number, 6, 2) <> substr(release_date, 3, 2)) OR (advisory_number GLOB ''ICSMA-[0-9][0-9]-*'' AND substr(advisory_number, 7, 2) <> substr(release_date, 3, 2)))', 1)
ON CONFLICT (regla_id, version_regla) DO NOTHING;

-- K3 en dos versiones: v1 (histórica) y v2 (vigente)
INSERT INTO dq_rules (regla_id, version_regla, activa, dimension, descripcion, tabla_objetivo,
                      expresion_sql, umbral_pct, fecha_version, motivo_cambio) VALUES
('K3', 1, 0, 'consistencia', 'Severidad en texto que no cuadra con el CVSS (solo bandas v3). Excluye NULL: los cuenta C1.', 'ics',
 'cvss IS NOT NULL AND cvss_severity IS NOT NULL AND lower(trim(cvss_severity)) <> CASE WHEN cvss >= 9 THEN ''critical'' WHEN cvss >= 7 THEN ''high'' WHEN cvss >= 4 THEN ''medium'' ELSE ''low'' END',
 2, '2026-12-17', NULL),
('K3', 2, 1, 'consistencia', 'Severidad en texto que no cuadra con el CVSS. Bandas v2 antes de 2015-06-10 (sin Critical), v3 después. Excluye NULL: los cuenta C1.', 'ics',
 'cvss IS NOT NULL AND cvss_severity IS NOT NULL AND lower(trim(cvss_severity)) <> CASE WHEN cvss >= 9 AND release_date >= ''2015-06-10'' THEN ''critical'' WHEN cvss >= 7 THEN ''high'' WHEN cvss >= 4 THEN ''medium'' ELSE ''low'' END',
 2, '2026-12-18',
 'v1 marcaba 92 filas de 2010-2014 correctas en CVSS v2 (sin Critical). La fuente no trae la versión de CVSS: corte por fecha de publicación de CVSS v3.0 (2015-06-10) como aproximación declarada. Frontera borrosa (15 Critical en 2012-2015; last_updated no lo explica).')
ON CONFLICT (regla_id, version_regla) DO NOTHING;

-- Control: 21 filas en el catálogo, 20 activas
-- (activas: 4 unicidad, 4 completitud, 6 validez, 5 consistencia, 1 exactitud)
SELECT dimension, COUNT(*) AS versiones, SUM(activa) AS activas
FROM dq_rules
GROUP BY dimension;

---------------------------------------------------------------
-- 4. Resultados: una fila por regla y ejecución.
--    SOLO AÑADIR: nunca DROP ni DELETE. Cada ejecución añade filas (histórico).
--    pasa: 1 = cumple el umbral, 0 = no cumple, NULL = monitorización.
---------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dq_results (
    regla_id          TEXT    NOT NULL,
    version_regla     INTEGER NOT NULL,   -- versión de la regla que se ejecutó
    fecha_ejecucion   TEXT    NOT NULL,   -- AAAA-MM-DD HH:MM:SS
    filas_evaluadas   INTEGER NOT NULL,
    filas_fallidas    INTEGER NOT NULL,
    porcentaje_fallo  REAL    NOT NULL,
    pasa              INTEGER,            -- 1 / 0 / NULL
    PRIMARY KEY (regla_id, version_regla, fecha_ejecucion),
    FOREIGN KEY (regla_id, version_regla) REFERENCES dq_rules (regla_id, version_regla)
);

-- Ejecutar las reglas ACTIVAS (repetir este INSERT cada vez que cambien los datos).
-- v_dq_run contiene la expresión de la versión activa de cada regla.
INSERT INTO dq_results (regla_id, version_regla, fecha_ejecucion, filas_evaluadas,
                        filas_fallidas, porcentaje_fallo, pasa)
SELECT r.regla,
       q.version_regla,
       datetime('now', 'localtime'),
       r.evaluadas,
       r.fallidas,
       ROUND(100.0 * r.fallidas / r.evaluadas, 3),
       CASE WHEN q.umbral_pct IS NULL THEN NULL
            WHEN 100.0 * r.fallidas / r.evaluadas <= q.umbral_pct THEN 1
            ELSE 0 END
FROM v_dq_run AS r
JOIN dq_rules AS q ON q.regla_id = r.regla AND q.activa = 1;

-- Control: resultado de la última ejecución
SELECT d.regla_id, d.version_regla, q.dimension, d.filas_evaluadas, d.filas_fallidas,
       d.porcentaje_fallo, q.umbral_pct, d.pasa
FROM dq_results AS d
JOIN dq_rules AS q ON q.regla_id = d.regla_id AND q.version_regla = d.version_regla
WHERE d.fecha_ejecucion = (SELECT MAX(fecha_ejecucion) FROM dq_results)
ORDER BY d.regla_id;

---------------------------------------------------------------
-- 5. Scorecard: % de reglas que pasan, por dimensión (última ejecución).
--    Las reglas de monitorización (sin umbral) se cuentan aparte.
---------------------------------------------------------------
DROP VIEW IF EXISTS v_scorecard;

CREATE VIEW v_scorecard AS
WITH ultima AS (
    SELECT d.*, q.dimension
    FROM dq_results AS d
    JOIN dq_rules AS q ON q.regla_id = d.regla_id AND q.version_regla = d.version_regla
    WHERE d.fecha_ejecucion = (SELECT MAX(fecha_ejecucion) FROM dq_results)
)
SELECT dimension,
       COUNT(pasa)                                AS reglas_con_umbral,
       SUM(pasa)                                  AS reglas_que_pasan,
       ROUND(100.0 * SUM(pasa) / COUNT(pasa), 1)  AS puntuacion_pct,
       SUM(pasa IS NULL)                          AS reglas_monitorizacion
FROM ultima
GROUP BY dimension
UNION ALL
SELECT 'TOTAL',
       COUNT(pasa), SUM(pasa),
       ROUND(100.0 * SUM(pasa) / COUNT(pasa), 1),
       SUM(pasa IS NULL)
FROM ultima;

SELECT * FROM v_scorecard;
