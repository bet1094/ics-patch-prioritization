# Hipótesis

Escritas el 12 de octubre de 2026, **antes** de ver los datos. No se modifican después: al final del proyecto se añade el resultado de cada una.

> Las fechas de este archivo salen de mis notas de trabajo. El repositorio se publicó el 2026-12-18 con un único commit, así que el historial de git no puede demostrarlas.

## Pregunta principal
Si un equipo de seguridad usa IA para priorizar parches industriales, ¿le lleva a parchear lo correcto? ¿Lo hace mejor que la regla "parchear todo con CVSS ≥ 9"?

## Hipótesis

| # | Hipótesis | Cómo se comprueba | Resultado |
|---|---|---|---|
| H1 | La IA no razona sobre la explotación: básicamente repite el CVSS. | Comparar la prioridad de la IA con las bandas de CVSS. Si coinciden casi siempre, la IA no aporta nada nuevo. | Pendiente |
| H2 | La IA afirma que hay explotación activa en casos donde no hay evidencia (alucinación). | CVE donde la IA dice "se explota" pero no están en KEV. | Pendiente |
| H3 | La IA prioriza peor las vulnerabilidades recientes. | Comparar aciertos de la IA en avisos antiguos y recientes. | Pendiente |
| H4 | La mayoría de las vulnerabilidades industriales con CVSS alto no tienen explotación confirmada en KEV. | % de CVE industriales con CVSS ≥ 9 que aparecen en KEV. | **Confirmada** (2026-10-31): de 1.100 avisos con CVSS ≥ 9, solo 60 (5,5 %) están en KEV. Medido por aviso, no por CVE: **cambio respecto a lo escrito** (la hipótesis decía "% de CVE"), porque el CVSS de la fuente es por aviso. |

## Predicción: ¿qué método se parecerá más a KEV?

**Orden esperado (de más a menos parecido a KEV): EPSS → IA → CVSS.**

- **EPSS** debería parecerse más, porque se construye con datos de ataques reales para predecir la explotación.
- **La IA** podría quedar en medio: lee el texto y puede "recordar" casos conocidos, pero no tiene datos de ataques recientes.
- **CVSS** debería parecerse menos, porque mide el daño posible, no si alguien está atacando.

## Umbrales (fijados el 2026-10-31, antes de ver los resultados)
- **Regla CVSS:** parchear si el CVSS del aviso es ≥ 9.
- **Regla EPSS:** parchear si el EPSS máximo de los CVE del aviso es ≥ 0,1 (10 % de probabilidad de explotación en 30 días).
- **Referencia:** un aviso tiene explotación confirmada si al menos uno de sus CVE está en KEV (hasta el 2026-10-12).

## Límites que hay que tener en cuenta
- No estar en KEV no prueba que una vulnerabilidad no se explote; solo que no hay explotación confirmada.
- EPSS cambia cada día: se usa una sola fecha de descarga, que se anota.
- La IA puede "recordar" avisos antiguos de su entrenamiento, lo que inflaría sus aciertos en esos casos.
- La muestra (~100 CVE) muestra una tendencia, no una cifra exacta.
