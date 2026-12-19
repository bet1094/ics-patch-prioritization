-- 06_equal_budget.sql
-- Comparación con el mismo presupuesto de parches.
-- En 03_verify.sql las reglas se comparan con umbrales fijos (CVSS ≥ 9 parchea 1.100 avisos,
-- EPSS ≥ 0,1 parchea 501). Aquí cada puntuación parchea el MISMO número de avisos que la otra regla.
--
-- Empates: muchos avisos comparten la misma puntuación (por ejemplo, 452 con CVSS 9,8).
-- Si el corte cae dentro de un grupo empatado, no hay un criterio objetivo para elegir cuáles entran.
-- Por eso se da el rango completo (peor y mejor desempate posible) y el valor esperado con un
-- desempate al azar: kev_por_encima + tomados × kev_del_grupo / tamaño_del_grupo.
--
-- Mismo universo que 03_verify.sql: avisos con CVSS numérico (3.995, de ellos 114 en KEV).
-- Un aviso sin EPSS cuenta como "no parchear" en la regla EPSS.

DROP TABLE IF EXISTS mismo_presupuesto;

CREATE TABLE mismo_presupuesto AS
WITH base AS (
    SELECT cvss, COALESCE(epss_max, -1) AS epss, en_kev
    FROM aviso
    WHERE cvss IS NOT NULL
),
presupuesto AS (
    SELECT SUM(CASE WHEN epss >= 0.1 THEN 1 ELSE 0 END) AS k_epss,   -- 501
           SUM(CASE WHEN cvss >= 9   THEN 1 ELSE 0 END) AS k_cvss    -- 1.100
    FROM base
),
-- A) CVSS parchea tantos avisos como la regla EPSS ≥ 0,1
nivel_cvss AS (
    SELECT cvss AS valor, COUNT(*) AS n, SUM(en_kev) AS kev FROM base GROUP BY cvss
),
acum_cvss AS (
    SELECT valor, n, kev,
           SUM(n)   OVER (ORDER BY valor DESC) - n   AS n_encima,
           SUM(kev) OVER (ORDER BY valor DESC) - kev AS kev_encima
    FROM nivel_cvss
),
corte_cvss AS (
    SELECT a.*, p.k_epss AS k, p.k_epss - a.n_encima AS tomados
    FROM acum_cvss a, presupuesto p
    WHERE a.n_encima < p.k_epss AND a.n_encima + a.n >= p.k_epss
),
-- B) EPSS parchea tantos avisos como la regla CVSS ≥ 9
nivel_epss AS (
    SELECT epss AS valor, COUNT(*) AS n, SUM(en_kev) AS kev FROM base GROUP BY epss
),
acum_epss AS (
    SELECT valor, n, kev,
           SUM(n)   OVER (ORDER BY valor DESC) - n   AS n_encima,
           SUM(kev) OVER (ORDER BY valor DESC) - kev AS kev_encima
    FROM nivel_epss
),
corte_epss AS (
    SELECT a.*, p.k_cvss AS k, p.k_cvss - a.n_encima AS tomados
    FROM acum_epss a, presupuesto p
    WHERE a.n_encima < p.k_cvss AND a.n_encima + a.n >= p.k_cvss
)
SELECT 'CVSS más alto' AS regla, k AS avisos_a_parchear,
       valor AS puntuacion_del_corte, n AS empatados_en_el_corte, tomados AS tomados_del_empate,
       kev_encima + MAX(0, tomados - (n - kev)) AS en_kev_minimo,
       kev_encima + MIN(kev, tomados)           AS en_kev_maximo,
       ROUND(kev_encima + 1.0 * tomados * kev / n, 1) AS en_kev_esperado
FROM corte_cvss
UNION ALL
SELECT 'EPSS más alto', k, valor, n, tomados,
       kev_encima + MAX(0, tomados - (n - kev)),
       kev_encima + MIN(kev, tomados),
       ROUND(kev_encima + 1.0 * tomados * kev / n, 1)
FROM corte_epss;

SELECT * FROM mismo_presupuesto;
