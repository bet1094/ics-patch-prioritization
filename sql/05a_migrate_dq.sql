-- 05a_migrate_dq.sql
-- Migración ÚNICA (2026-12-18): pasar dq_rules y dq_results al esquema con
-- versiones (version_regla) SIN borrar nada. dq_results es solo-añadir.
-- Base de datos: data/ics_project.db. Ejecutar en DB Browser, en este orden:
--   PASO 1 (este archivo, bloque 1)  →  PASO 2 (05_data_quality.sql entero)
--   →  PASO 3 (este archivo, bloque 3). Ctrl+S después de cada paso.

---------------------------------------------------------------
-- PASO 1. Archivar las tablas antiguas con otro nombre (no se borran).
--   dq_results_v0: la ejecución del 2026-12-18 (esquema sin versión).
--   dq_rules_v0:   el catálogo antiguo (clave solo regla_id).
---------------------------------------------------------------
ALTER TABLE dq_results RENAME TO dq_results_v0;
ALTER TABLE dq_rules   RENAME TO dq_rules_v0;

---------------------------------------------------------------
-- PASO 2. Ejecutar 05_data_quality.sql entero.
--   Crea dq_rules y dq_results con versiones y añade una ejecución nueva.
---------------------------------------------------------------

---------------------------------------------------------------
-- PASO 3. Copiar la ejecución antigua al histórico nuevo.
--   Esa ejecución usó K3 versión 2 (la vista ya tenía el corte de 2015);
--   el resto de reglas, versión 1.
---------------------------------------------------------------
INSERT INTO dq_results (regla_id, version_regla, fecha_ejecucion, filas_evaluadas,
                        filas_fallidas, porcentaje_fallo, pasa)
SELECT regla_id,
       CASE WHEN regla_id = 'K3' THEN 2 ELSE 1 END,
       fecha_ejecucion, filas_evaluadas, filas_fallidas, porcentaje_fallo, pasa
FROM dq_results_v0;

-- Control: debe haber 2 ejecuciones de 20 reglas cada una
SELECT fecha_ejecucion, COUNT(*) AS reglas, SUM(pasa) AS pasan
FROM dq_results
GROUP BY fecha_ejecucion
ORDER BY fecha_ejecucion;
