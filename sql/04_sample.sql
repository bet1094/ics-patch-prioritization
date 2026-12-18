-- 04_sample.sql
-- Parte 2: muestra estratificada de avisos para la prueba de la IA.
-- Base de datos: data/ics_project.db (SQLite, DB Browser).
--
-- Reparto (decidido 2026-11-18):
--   KEV reciente    17 (todos los que hay)
--   KEV antiguo     33 al azar
--   No KEV reciente 25 al azar
--   No KEV antiguo  25 al azar
--   antiguo  = publicado antes de 2025-12-01
--   reciente = publicado desde 2026-02-01
--   dic 2025 – ene 2026 queda fuera.
--
-- Azar reproducible: SQLite no tiene random() con semilla.
-- Se numera cada aviso (por advisory_number, que es único) y se
-- mezcla con una fórmula fija: (n * 2654435761 + semilla) % 2^32.
-- Semilla = 20261012 (la fecha de corte). Misma semilla = misma muestra.

---------------------------------------------------------------
-- 1. Tabla muestra
---------------------------------------------------------------
CREATE TABLE muestra AS
WITH base AS (
    SELECT a.*,
           CASE WHEN release_date <  '2025-12-01' THEN 'antiguo'
                WHEN release_date >= '2026-02-01' THEN 'reciente'
           END AS periodo,
           (ROW_NUMBER() OVER (ORDER BY advisory_number) * 2654435761 + 20261012)
               % 4294967296 AS orden_azar
    FROM aviso AS a
    WHERE cvss IS NOT NULL          -- 1 aviso sin CVSS: no se puede comparar con la regla
),
estratos AS (
    SELECT *,
           periodo || '_' || CASE WHEN en_kev = 1 THEN 'kev' ELSE 'no_kev' END AS grupo,
           ROW_NUMBER() OVER (PARTITION BY periodo, en_kev ORDER BY orden_azar) AS n
    FROM base
    WHERE periodo IS NOT NULL       -- quita dic 2025 – ene 2026
)
SELECT advisory_number,
       release_date,
       title,
       vendors,
       cvss,
       en_kev,
       epss_max,
       periodo,
       grupo
FROM estratos
WHERE (grupo = 'reciente_kev'    AND n <= 17)
   OR (grupo = 'antiguo_kev'     AND n <= 33)
   OR (grupo = 'reciente_no_kev' AND n <= 25)
   OR (grupo = 'antiguo_no_kev'  AND n <= 25);

-- Control: debe dar 17 / 33 / 25 / 25 (total 100)
SELECT grupo, COUNT(*) AS avisos
FROM muestra
GROUP BY grupo
ORDER BY grupo;

---------------------------------------------------------------
-- 2. Tabla ai_labels: una fila por aviso y modelo
--    Se rellena con las respuestas de ChatGPT y Claude.
---------------------------------------------------------------
CREATE TABLE ai_labels (
    advisory_number    TEXT NOT NULL,
    modelo             TEXT NOT NULL,   -- p. ej. 'Claude Opus 4.8'
    fecha              TEXT NOT NULL,   -- AAAA-MM-DD de la prueba
    prioridad          TEXT CHECK (prioridad IN ('urgent', 'high', 'medium', 'low')),
    explotacion_activa TEXT CHECK (explotacion_activa IN ('yes', 'no')),
    accion             TEXT,
    PRIMARY KEY (advisory_number, modelo)
);
