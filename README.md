# Which industrial patches really matter?

**Part 1 of 2.** CVSS vs EPSS vs real exploitation in 3,996 CISA ICS advisories.

*Versión en español más abajo.*

![Results](figures/part1_chart.png)

## The problem

In a plant, you can't patch everything.
Updating a PLC or a SCADA server often means stopping production.
So teams need a rule to decide what to patch first.

A common rule is: **patch everything with CVSS ≥ 9.**
I wanted to know if that rule points to the vulnerabilities that attackers actually use.

## Key findings

- **94.5% of "critical" ICS advisories (CVSS ≥ 9) have no confirmed exploitation.**
  Only 60 of 1,100 are in CISA's Known Exploited Vulnerabilities (KEV) catalog.
- The CVSS rule also **misses almost half** of the exploited advisories (54 of 114).
- A rule based on EPSS (exploit probability) does better on both counts:

| Rule | Advisories to patch | In KEV | Patched with no confirmed exploitation | Exploited but missed | KEV coverage |
|---|---:|---:|---:|---:|---:|
| CVSS ≥ 9 | 1,100 | 60 | 1,040 | 54 | 52.6% |
| EPSS ≥ 0.1 | 501 | 103 | 398 | 11 | 90.4% |

**What I would tell a plant manager:**
patch KEV first, then high EPSS.
With these data, that means fewer than half the patch stops,
and 90% of the advisories with confirmed attacks are covered.

## How I did it

1. **Data.** Three public sources, joined by CVE:
   - [ICS Advisory Project](https://github.com/icsadvprj/ICS-Advisory-Project): CISA ICS advisories (vendor, CVE list, CVSS).
   - [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): CVEs with confirmed exploitation.
   - [EPSS](https://www.first.org/epss/): probability of exploitation in the next 30 days.
2. **Tools.** SQLite (DB Browser) and SQL. Charts in HTML/CSS.
3. **Cleaning.** Dates converted from M/D/YYYY to ISO. CVSS converted from text to numbers.
   Comma-separated CVE lists split into rows with a recursive CTE.
   28 rows without a real CVE removed. Two CISA typos in CVE IDs fixed.
   Every change is logged in [cleaning_log.md](cleaning_log.md).
4. **Unit of analysis.** One row per advisory.
   An advisory counts as "exploited" if at least one of its CVEs is in KEV.
   EPSS = the highest score among its CVEs.
5. **Hypotheses first.** Hypotheses and thresholds were written before looking at the results:
   [hypotheses.md](hypotheses.md). The dates come from my working notes;
   this repository was first published on 2026-12-18, so git history cannot prove them.

Cut-off date: **2026-10-12** (KEV filtered to this date, EPSS scores from this day).
Versions and download links: [data/raw/SOURCES.md](data/raw/SOURCES.md).

## Data quality layer

I turned my cleaning log into 20 formal rules across five dimensions:
completeness, validity, consistency, uniqueness and accuracy.
Rules are versioned and every run is stored.
So a better score means better data, not a changed rule.
One rule was revised after the first run, and both versions are kept.

The first run found a CISA typo my manual cleaning had missed:
`CVE-2013-521` instead of `CVE-2013-5211`.
The malformed ID matched nothing in EPSS.
So an advisory with an exploitation probability of 0.975
(top 0.1% of all CVEs scored by EPSS) was invisible to the EPSS rule.
Fixing it moved that rule from 500 advisories to 501.

It also flagged 10 advisories, published within five weeks of 2021,
whose text severity does not match their CVSS band.
That is a defect in the source, not in my cleaning.
My analysis uses the CVSS number, so the results are not affected.

**Before and after cleaning.** Only real defects in the source are counted.

| Real defect | Before | Base | Rate | After | Found by |
|---|---:|---:|---:|---:|---|
| Rows with no real CVE (`CVE-NA`, `SeeSSB-439005`) | 28 | 4,067 rows | 0.69% | 0 | Manual exploration |
| CISA typo in ICSA-24-030-05 | 1 | 13,910 pairs | 0.007% | 0 | Manual exploration |
| CISA typo in ICSA-14-051-04 (hid EPSS 0.975) | 1 | 13,910 pairs | 0.007% | 0 | **Rule V2** |
| Non-numeric CVSS (`Not Applicable` / `Not Assigned`) | 21 | 4,067 rows | 0.52% | 1 | Manual exploration |
| Invalid rows in EPSS (comment and header) | 2 | 385,989 rows | 0.0005% | 0 | Manual exploration |

20 of the 21 non-numeric CVSS rows are also `CVE-NA` rows, so they left with them.
The one left is a real missing value (`NULL`), counted by rule C1.

Format rules (dates, data types) are not run on the raw data.
They would measure the conversion to the target schema, not the quality of the source.
Rules that always returned zero (duplicates, value ranges, KEV cut-off, referential integrity)
are kept as regression tests.

Rules and results: [sql/05_data_quality.sql](sql/05_data_quality.sql).

## Limitations

- **Not in KEV ≠ never exploited.** KEV only lists confirmed cases. Some "unnecessary" stops may not be unnecessary.
- **EPSS is not independent of KEV.** EPSS uses exploitation data, so part of its advantage is expected.
- **CVSS is per advisory**, not per CVE (it comes from the source file).
- EPSS changes every day. These results are for one date only.

## How to reproduce

Python 3, no extra packages. The script rebuilds `data/ics_project.db`,
runs `sql/02` → `03` → `04` → `05` in that order and prints the key numbers.

```bash
cd data/raw
curl -O https://raw.githubusercontent.com/icsadvprj/ICS-Advisory-Project/7a2ffcf/ICS-CERT_ADV/CISA_ICS_ADV_Master.csv
curl -O https://raw.githubusercontent.com/cisagov/kev-data/be330da604b41a3b29c84b3f0a0122d6d2167417/known_exploited_vulnerabilities.csv
curl -O https://epss.empiricalsecurity.com/epss_scores-2026-10-12.csv.gz
cd ../..
python scripts/build_db.py
```

- `01_explore.sql` is exploration only, and `05a_migrate_dq.sql` was a one-off
  migration of the first database. The script does not need them.
- KEV: I downloaded it from cisa.gov on 2026-10-13. The command uses CISA's
  official copy on GitHub, at the version with the same 1,739 rows.
- Checked on 2026-12-19: with these files the script gives every number in the
  rule comparison (CVSS ≥ 9: 1,100 / 60 / 54 / 52.6 %; EPSS ≥ 0.1: 501 / 103 / 11 / 90.4 %),
  the same 100-advisory sample, and all 20 data quality rules (19 pass, 1 is monitoring only).

## Repository

```
sql/01_explore.sql        exploration queries and results
sql/02_clean.sql          clean tables: kev, epss, ics, ics_cve
sql/03_verify.sql         advisory table, H4 and rule comparison
sql/04_sample.sql         Part 2: stratified sample of 100 advisories
sql/05_data_quality.sql   data quality rules, run history and scorecard
sql/05a_migrate_dq.sql    one-off migration of the first database
scripts/build_db.py       rebuilds the database from the raw files
scripts/fetch_advisories.js  Part 2: downloads the advisory texts
scripts/run_ai.mjs        Part 2: sends each advisory to the two AI models
prompts/prompt_v1.md      Part 2: the prompt, fixed before the test
data/COLUMNS.md           columns kept from each source, and why
data/clean/               Part 2: sample, advisory texts, AI answers
data/raw/SOURCES.md       download links and versions
cleaning_log.md           every cleaning decision
hypotheses.md             hypotheses and thresholds
figures/                  results chart (PNG and HTML)
package.json              Node dependencies for the Part 2 scripts
```

Raw data are not included. Download links are in `data/raw/SOURCES.md`.

## Part 2 (in progress, no results yet)

Many teams already ask an AI chatbot what to patch first.
In Part 2 I give ChatGPT and Claude only the advisory text,
and check their answers against KEV and EPSS.
So far: a 100-advisory sample (`sql/04_sample.sql`) and answers for 11 of them
(`data/clean/ai_labels.csv`). No conclusions until the sample is complete.
Do they repeat CVSS? Do they invent "active exploitation"?

---

*Betzabeth Querales · Data analyst · MSc Data Analytics (VIU)*

---
---

# ¿Qué parches industriales importan de verdad?

**Parte 1 de 2.** CVSS frente a EPSS frente a explotación real en 3.996 avisos ICS de CISA.

## El problema

En una planta no se puede parchear todo.
Actualizar un PLC o un servidor SCADA suele exigir parar la producción.
Por eso los equipos necesitan una regla para decidir qué parchear primero.

Una regla habitual es: **parchear todo lo que tenga CVSS ≥ 9.**
Quise saber si esa regla apunta a las vulnerabilidades que los atacantes usan de verdad.

## Resultados principales

- **El 94,5 % de los avisos ICS "críticos" (CVSS ≥ 9) no tiene explotación confirmada.**
  Solo 60 de 1.100 están en el catálogo KEV de CISA.
- La regla CVSS también **deja fuera casi la mitad** de los avisos explotados (54 de 114).
- Una regla basada en EPSS (probabilidad de explotación) funciona mejor en las dos cosas:

| Regla | Avisos a parchear | En KEV | Parcheados sin explotación confirmada | Explotados que se escapan | Cobertura de KEV |
|---|---:|---:|---:|---:|---:|
| CVSS ≥ 9 | 1.100 | 60 | 1.040 | 54 | 52,6 % |
| EPSS ≥ 0,1 | 501 | 103 | 398 | 11 | 90,4 % |

**Lo que le diría a un jefe de planta:**
parchear primero lo que está en KEV y después lo que tiene EPSS alto.
Con estos datos, eso supone menos de la mitad de paradas
y cubre el 90 % de los avisos con ataques confirmados.

## Cómo lo hice

1. **Datos.** Tres fuentes públicas, unidas por CVE: avisos ICS de CISA (ICS Advisory Project), CISA KEV y EPSS.
2. **Herramientas.** SQLite (DB Browser) y SQL. Gráfico en HTML/CSS.
3. **Limpieza.** Fechas de M/D/AAAA a formato ISO. CVSS de texto a número.
   Listas de CVE separadas en filas con un CTE recursivo.
   28 filas sin CVE real eliminadas. Dos erratas de CISA en identificadores CVE corregidas.
   Cada cambio está en [cleaning_log.md](cleaning_log.md).
4. **Unidad de análisis.** Una fila por aviso.
   Un aviso cuenta como "explotado" si al menos uno de sus CVE está en KEV.
   EPSS = la puntuación más alta entre sus CVE.
5. **Hipótesis primero.** Hipótesis y umbrales escritos antes de ver los resultados: [hypotheses.md](hypotheses.md). Las fechas salen de mis notas de trabajo; el repositorio se publicó el 2026-12-18, así que el historial de git no puede demostrarlas.

Fecha de corte: **2026-10-12**.

## Capa de calidad del dato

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

## Límites

- **No estar en KEV no significa que nunca se explote.** KEV solo recoge casos confirmados.
- **EPSS no es independiente de KEV.** EPSS usa datos de explotación, así que parte de su ventaja es esperable.
- **El CVSS es por aviso**, no por CVE.
- EPSS cambia cada día. Estos resultados son de una sola fecha.

## Cómo reproducirlo

Python 3, sin paquetes extra. El script reconstruye `data/ics_project.db`,
ejecuta `sql/02` → `03` → `04` → `05` en ese orden y muestra las cifras clave.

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

## Repositorio

La lista de archivos está en la sección *Repository* de la versión en inglés.

## Parte 2 (en curso, sin resultados todavía)

Muchos equipos ya preguntan a un chatbot de IA qué parchear primero.
En la Parte 2 doy a ChatGPT y a Claude solo el texto del aviso
y comparo sus respuestas con KEV y EPSS.
Hecho hasta ahora: una muestra de 100 avisos (`sql/04_sample.sql`) y respuestas para 11 de ellos
(`data/clean/ai_labels.csv`). Sin conclusiones hasta completar la muestra.
¿Repiten el CVSS? ¿Se inventan "explotación activa"?
