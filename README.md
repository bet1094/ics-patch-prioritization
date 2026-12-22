# Which industrial patches really matter?

*Where data and metrics mislead: here, the "patch everything with CVSS ≥ 9" rule.*

![CVSS ≥ 9 vs EPSS ≥ 0.1: advisories to patch and KEV coverage](figures/part1_chart.png)

**Question.** A plant cannot patch everything, so many teams patch every vulnerability
with CVSS ≥ 9. Does that rule point to the vulnerabilities attackers actually use?

**Result.** In 3,996 CISA ICS advisories, 94.5 % of the "critical" ones (CVSS ≥ 9)
have no confirmed exploitation in CISA KEV. A rule based on EPSS ≥ 0.1 patches
501 advisories instead of 1,100 and covers 90.4 % of the exploited ones (CVSS ≥ 9: 52.6 %).
With the same number of patches, EPSS still wins: at 501 patches CVSS catches 18–47 exploited
advisories (EPSS: 103); at 1,100, EPSS catches 110 of 114 (CVSS: 60).

**Data quality.** 20 SQL rules check the data. One of them found a CISA typo
that hid an advisory with an EPSS score of 0.975.

**How.** SQLite and SQL. To reproduce: `python scripts/build_db.py` (steps below).

*Part 1 of 2. Full version in Spanish below.*

---

# Versión en español

*Dónde engañan los datos y las métricas: aquí, la regla "parchear todo lo que tenga CVSS ≥ 9".*

**Parte 1 de 2.** CVSS frente a EPSS frente a explotación real en 3.996 avisos ICS de CISA.

## Pregunta de negocio

En una planta no se puede parchear todo.
Actualizar un PLC o un servidor SCADA suele exigir parar la producción.
Por eso los equipos necesitan una regla para decidir qué parchear primero.

Una regla habitual es: **parchear todo lo que tenga CVSS ≥ 9.**
Quise saber si esa regla apunta a las vulnerabilidades que los atacantes usan de verdad.

## Resultado

- **El 94,5 % de los avisos ICS "críticos" (CVSS ≥ 9) no tiene explotación confirmada.**
  Solo 60 de 1.100 están en el catálogo KEV de CISA.
- La regla CVSS también **deja fuera casi la mitad** de los avisos explotados (54 de 114).
- Una regla basada en EPSS (probabilidad de explotación) funciona mejor en las dos cosas:

| Regla | Avisos a parchear | En KEV | Parcheados sin explotación confirmada | Explotados que se escapan | Cobertura de KEV |
|---|---:|---:|---:|---:|---:|
| CVSS ≥ 9 | 1.100 | 60 | 1.040 | 54 | 52,6 % |
| EPSS ≥ 0,1 | 501 | 103 | 398 | 11 | 90,4 % |

- **Con el mismo número de parches, EPSS sigue ganando** ([`sql/06_equal_budget.sql`](sql/06_equal_budget.sql)).
  Las reglas de arriba no parchean lo mismo (1.100 frente a 501), así que repetí la comparación
  dando a cada puntuación el presupuesto de la otra:

| Presupuesto | Elegidos por CVSS más alto: en KEV | Elegidos por EPSS más alto: en KEV |
|---|---:|---:|
| 501 avisos | 18–47 (33,8 de media) | **103** (90,4 %) |
| 1.100 avisos | 60 (52,6 %) | **110** (96,5 %) |

  El rango de CVSS sale de los empates: para llegar a 501 hay que elegir 246 de los 452 avisos
  con CVSS 9,8, y no hay un criterio objetivo para decidir cuáles. Ni el mejor desempate posible
  (47) llega a la mitad de lo que consigue EPSS. El 33,8 es el valor esperado con un desempate al azar.

**Lo que le diría a un jefe de planta:**
parchear primero lo que está en KEV y después lo que tiene EPSS alto.
Con estos datos, eso supone menos de la mitad de paradas
y cubre el 90 % de los avisos con ataques confirmados.

## Cómo lo hice

1. **Datos.** Tres fuentes públicas, unidas por CVE: avisos ICS de CISA (ICS Advisory Project), CISA KEV y EPSS.
2. **Herramientas.** SQLite y SQL. Gráfico en HTML/CSS.
3. **Limpieza.** Fechas de M/D/AAAA a formato ISO. CVSS de texto a número.
   Listas de CVE separadas en filas con un CTE recursivo.
   28 filas sin CVE real eliminadas. Dos erratas de CISA en identificadores CVE corregidas.
   Cada cambio está en [cleaning_log.md](cleaning_log.md).
4. **Unidad de análisis.** Una fila por aviso.
   Un aviso cuenta como "explotado" si al menos uno de sus CVE está en KEV.
   EPSS = la puntuación más alta entre sus CVE.
5. **Hipótesis primero.** Hipótesis y umbrales escritos antes de ver los resultados: [hypotheses.md](hypotheses.md). Las fechas salen de mis notas de trabajo; el repositorio se publicó el 2026-12-18, así que el historial de git no puede demostrarlas.

Fecha de corte: **2026-10-12**.

## Calidad del dato: qué se comprobó

Convertí mi registro de limpieza en 20 reglas formales, repartidas en cinco dimensiones:
completitud, validez, consistencia, unicidad y exactitud.
Las reglas están versionadas y cada ejecución se guarda.
Así, una puntuación mejor significa datos mejores, y no una regla cambiada.
Una regla se revisó tras la primera ejecución, y se conservan las dos versiones.

La primera ejecución encontró una errata de CISA que mi limpieza manual no vio:
`CVE-2013-521` en vez de `CVE-2013-5211`.
El identificador mal escrito no cruzaba con EPSS.
Por eso un aviso con probabilidad de explotación de 0,975
(el 0,1 % más alto de todos los CVE que puntúa EPSS) era invisible para la regla EPSS.
Al corregirlo, la regla pasa de 500 avisos a 501.

También marcó 10 avisos, publicados en cinco semanas de 2021,
cuya severidad en texto no cuadra con su banda CVSS.
Es un defecto de la fuente, no de mi limpieza.
Mi análisis usa el número CVSS, así que los resultados no cambian.

**Antes y después de la limpieza.** Solo se cuentan defectos reales de la fuente.

| Defecto real | Antes | Base | Tasa | Después | Detectado por |
|---|---:|---:|---:|---:|---|
| Filas sin CVE real (`CVE-NA`, `SeeSSB-439005`) | 28 | 4.067 filas | 0,69 % | 0 | Exploración manual |
| Errata de CISA en ICSA-24-030-05 | 1 | 13.910 pares | 0,007 % | 0 | Exploración manual |
| Errata de CISA en ICSA-14-051-04 (ocultaba EPSS 0,975) | 1 | 13.910 pares | 0,007 % | 0 | **Regla V2** |
| CVSS no numérico (`Not Applicable` / `Not Assigned`) | 21 | 4.067 filas | 0,52 % | 1 | Exploración manual |
| Filas no válidas en EPSS (comentario y cabecera) | 2 | 385.989 filas | 0,0005 % | 0 | Exploración manual |

20 de las 21 filas con CVSS no numérico son también filas `CVE-NA`, así que se fueron con ellas.
La que queda es un valor que falta de verdad (`NULL`), y lo cuenta la regla C1.

Las reglas de formato (fechas, tipos de dato) no se evalúan sobre los datos crudos,
porque medirían la conversión al esquema de destino, no la calidad de la fuente.
Las reglas que siempre dieron cero (duplicados, rangos de valores, corte de KEV, integridad referencial)
se mantienen como tests de regresión.

## Limitaciones

- **No estar en KEV no significa que nunca se explote.** KEV solo recoge casos confirmados.
- **EPSS no es independiente de KEV, y no se puede comprobar si anticipa la explotación.** EPSS usa datos de
  explotación, así que parte de su ventaja es esperable. Intenté medirlo con el EPSS de un año antes
  (2025-10-12, [`sql/07_prospective_check.sql`](sql/07_prospective_check.sql)): de los 3.375 avisos que ya
  existían y no estaban en KEV, **solo 4 entraron en KEV en los 12 meses siguientes**. CVSS ≥ 9 (891 parches)
  acertó 3 y EPSS ≥ 0,1 (346 parches) acertó 2. Con 4 casos no se puede concluir nada, y con fechas
  anteriores (2022–2024) nunca hay más de 8: los avisos ICS antiguos casi nunca entran en KEV después.
- **El CVSS es por aviso**, no por CVE.
- EPSS cambia cada día. Estos resultados son de una sola fecha.
- **Empates en CVSS.** Con el mismo presupuesto, el resultado de CVSS depende de cómo se desempate
  dentro del grupo de 9,8; por eso se da como rango.

## Cómo reproducirlo

Python 3, sin paquetes extra. El script reconstruye `data/ics_project.db`,
ejecuta `sql/02` → `03` → `04` → `05` → `06` en ese orden y muestra las cifras clave.

```bash
cd data/raw
curl -O https://raw.githubusercontent.com/icsadvprj/ICS-Advisory-Project/7a2ffcf/ICS-CERT_ADV/CISA_ICS_ADV_Master.csv
curl -O https://raw.githubusercontent.com/cisagov/kev-data/be330da604b41a3b29c84b3f0a0122d6d2167417/known_exploited_vulnerabilities.csv
curl -O https://epss.empiricalsecurity.com/epss_scores-2026-10-12.csv.gz
cd ../..
python scripts/build_db.py
```

- `01_explore.sql` es solo exploración y `05a_migrate_dq.sql` fue una migración
  única de la primera base de datos. El script no los necesita.
- KEV: lo descargué de cisa.gov el 2026-10-13. El comando usa la copia oficial
  de CISA en GitHub, en la versión con las mismas 1.739 filas.
- Comprobado el 2026-12-19: con estos archivos el script da todas las cifras de la
  comparación de reglas (CVSS ≥ 9: 1.100 / 60 / 54 / 52,6 %; EPSS ≥ 0,1: 501 / 103 / 11 / 90,4 %),
  la misma muestra de 100 avisos y las 20 reglas de calidad (19 pasan, 1 es solo de monitorización).
  La comparación con el mismo presupuesto se contrastó además con 500 desempates al azar:
  media 33,7 (SQL: 33,8), todos dentro del rango 18–47.

## Archivos

```
sql/01_explore.sql           consultas de exploración y resultados
sql/02_clean.sql             tablas limpias: kev, epss, ics, ics_cve
sql/03_verify.sql            tabla por aviso, H4 y comparación de reglas
sql/04_sample.sql            Parte 2: muestra estratificada de 100 avisos
sql/05_data_quality.sql      reglas de calidad, historial de ejecuciones y puntuación
sql/06_equal_budget.sql      comparación de reglas con el mismo número de parches
sql/07_prospective_check.sql  comprobación con el EPSS de un año antes (opcional)
sql/05a_migrate_dq.sql       migración única de la primera base de datos
scripts/build_db.py          reconstruye la base de datos desde los archivos crudos
scripts/fetch_advisories.js  Parte 2: descarga el texto de los avisos
scripts/run_ai.mjs           Parte 2: envía cada aviso a los dos modelos de IA
prompts/prompt_v1.md         Parte 2: el prompt, fijado antes de la prueba
data/COLUMNS.md              columnas que se conservan de cada fuente, y por qué
data/clean/                  Parte 2: muestra, textos de los avisos, respuestas de la IA
data/raw/SOURCES.md          enlaces de descarga y versiones
cleaning_log.md              cada decisión de limpieza
hypotheses.md                hipótesis y umbrales
figures/                     gráfico de resultados (PNG y HTML)
package.json                 dependencias de Node para los scripts de la Parte 2
```

Los datos crudos no se incluyen: los enlaces están en [data/raw/SOURCES.md](data/raw/SOURCES.md).

## Parte 2 (en curso, sin resultados todavía)

Muchos equipos ya preguntan a un chatbot de IA qué parchear primero.
En la Parte 2 doy a ChatGPT y a Claude solo el texto del aviso
y comparo sus respuestas con KEV y EPSS.
Hecho hasta ahora: una muestra de 100 avisos (`sql/04_sample.sql`) y respuestas para 11 de ellos
(`data/clean/ai_labels.csv`). Sin conclusiones hasta completar la muestra.
¿Repiten el CVSS? ¿Se inventan "explotación activa"?

## Autora

Betzabeth Querales · Data Quality / Validación de datos · Máster en Data Analytics (VIU) · [LinkedIn](https://www.linkedin.com/in/betzabeth-querales)
