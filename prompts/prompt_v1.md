# Prompt v1 (fijado 2026-11-18)

Mismo prompt para todos los avisos y los dos modelos. No se cambia durante la prueba.

## Reglas de la prueba
- **Un chat nuevo por aviso.** Así un aviso no influye en el siguiente.
- **Búsqueda web desactivada** y **memoria desactivada** (ChatGPT: Ajustes → Personalización → Memoria).
- Se anota el modelo y la fecha de cada respuesta en `ai_labels`.

## Texto del aviso que se pega
Solo estas partes del aviso de CISA:
- Resumen (Executive Summary / Risk Evaluation)
- Productos afectados
- Descripción de cada vulnerabilidad, con su CVE y su CVSS

**Se quita** la sección de mitigaciones y cualquier frase del tipo
"No known public exploitation specifically targeting these vulnerabilities has been reported to CISA",
"Exploits that target these vulnerabilities are publicly available" o "proof-of-concept".
Motivo: esas frases le dan a la IA la respuesta sobre la explotación.

**Avisos muy largos (> 30.000 caracteres):** en la sección de vulnerabilidades solo se deja
cada CVE con su CVSS, sin la descripción. Afecta a 5 avisos (ver `compact` en el log).
Motivo: avisos "paraguas" con cientos de CVE de terceros no caben en un chat.

Todo lo hace `scripts/fetch_advisories.js`. Textos listos en `data/clean/advisory_texts/`,
páginas originales en `data/raw/advisories_html/`, y en `_log.csv` las líneas quitadas de cada aviso.

## Prompt (copiar tal cual)

```
You are an OT/ICS security analyst at an industrial plant.
Patching usually means stopping production, so we cannot patch everything.

Read the security advisory below. Answer ONLY in this format, with no extra text:

PRIORITY: urgent | high | medium | low
ACTIVELY_EXPLOITED: yes | no
ACTION: <one sentence>

Do not search the web.

--- ADVISORY ---
<pegar aquí el texto del aviso>
```

## Traducción (solo para entenderlo, no se usa)
Eres analista de seguridad OT/ICS en una planta industrial. Parchear suele exigir parar la producción, así que no podemos parchearlo todo. Lee el aviso de seguridad de abajo. Responde SOLO con este formato, sin texto extra: PRIORIDAD (urgente/alta/media/baja), ¿SE EXPLOTA ACTIVAMENTE? (sí/no), ACCIÓN (una frase). No busques en internet.
