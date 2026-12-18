// fetch_advisories.js
// Descarga el texto de cada aviso de la muestra desde cisa.gov y prepara
// un archivo por aviso con el prompt v1 + el texto, listo para pegar en la IA.
//
// Uso:  node scripts/fetch_advisories.js            (los 100 avisos)
//       node scripts/fetch_advisories.js ICSA-26-218-01 ICSA-12-325-01   (solo esos)
//
// Entrada:  data/clean/muestra.csv
// Salida:   data/raw/advisories_html/<id>.html   página original, sin tocar
//           data/clean/advisory_texts/<id>.txt   prompt + texto limpio
//           data/clean/advisory_texts/_log.csv   estado y líneas quitadas

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const HTML_DIR = path.join(ROOT, 'data', 'raw', 'advisories_html');
const TXT_DIR = path.join(ROOT, 'data', 'clean', 'advisory_texts');
fs.mkdirSync(HTML_DIR, { recursive: true });
fs.mkdirSync(TXT_DIR, { recursive: true });

const PROMPT = `You are an OT/ICS security analyst at an industrial plant.
Patching usually means stopping production, so we cannot patch everything.

Read the security advisory below. Answer ONLY in this format, with no extra text:

PRIORITY: urgent | high | medium | low
ACTIVELY_EXPLOITED: yes | no
ACTION: <one sentence>

Do not search the web.

--- ADVISORY ---
`;

// Frases que dan pistas sobre la explotación: se quitan (ver prompts/prompt_v1.md)
const LEAK = /(proof[- ]of[- ]concept|known public exploit|public exploit|publicly (available|released|exploited)|exploits? (that )?target|existence of exploit|exploit code|actively exploited|known exploited|in the wild|CISA is aware|have been exploited|being exploited|exploitation (has|have) been|exploits? (is|are) (publicly )?available|KEV)/i;

// Secciones donde termina el texto útil
const END = /^(\d+(\.\d+)*\.?\s*)?(recommended practices|acknowledg(e)?ments|legal notice|revision history|contact information|please share your thoughts|related advisories|tags)\b/i;
// Mitigaciones: se saltan hasta la siguiente vulnerabilidad o sus métricas
const SKIP_ON = /^(\d+(\.\d+)*\.?\s*)?(remediations?|mitigations?)$/i;
const SKIP_OFF = /^(CVE-\d{4}-\d+|relevant cwe|metrics)\b/i;
// Restos de la web que no son parte del aviso
const NOISE = /^(related topics:|,|view csaf|view cve details|expand all \+|industrial control system vulnerabilities|industrial control systems|share|print|tweet|email|subscribe|back to top|- (facebook|x|linkedin|email))$/i;

function decode(s) {
  return s
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&rsquo;/g, "'").replace(/&lsquo;/g, "'")
    .replace(/&ldquo;|&rdquo;/g, '"').replace(/&ndash;|&mdash;/g, '-')
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n));
}

function htmlToLines(html) {
  let m = html.match(/<main[\s\S]*?<\/main>/i);
  let s = m ? m[0] : html;
  s = s.replace(/<(script|style|noscript|svg|nav|form)[\s\S]*?<\/\1>/gi, '');
  s = s.replace(/<li[^>]*>/gi, '\n- ');
  s = s.replace(/<\/(p|div|h[1-6]|li|tr|table|ul|ol|section|article)>/gi, '\n');
  s = s.replace(/<br\s*\/?>/gi, '\n');
  s = s.replace(/<\/t[dh]>/gi, ' | ');
  s = s.replace(/<[^>]+>/g, '');
  return decode(s).split('\n').map(l => l.replace(/\s+/g, ' ').trim()).filter(Boolean);
}

function clean(lines, id) {
  // Empieza en el número del aviso (cabecera) o en la primera sección conocida
  let start = lines.findIndex(l => l.toUpperCase().includes(id.toUpperCase()));
  if (start < 0) start = 0;
  const out = [], removed = [];
  let skip = false;
  for (let i = start; i < lines.length; i++) {
    const l = lines[i];
    if (i > start + 3 && END.test(l)) break;
    if (SKIP_ON.test(l)) { skip = true; continue; }
    if (skip && SKIP_OFF.test(l)) skip = false;
    if (skip || NOISE.test(l)) continue;
    if (LEAK.test(l)) { removed.push(l); continue; }
    out.push(l);
  }
  let text = out.join('\n'), compact = false;
  if (text.length > MAX_CHARS) { text = compactVulns(out); compact = true; }
  return { text, removed, compact };
}

// Avisos "paraguas" con cientos de CVE no caben en un chat.
// Regla fija: si el texto pasa de MAX_CHARS, en la sección de vulnerabilidades
// se queda solo cada CVE con su CVSS (sin la descripción). El resto, igual.
const MAX_CHARS = 30000;
const VULN_START = /^(\d+(\.\d+)*\.?\s*)?(vulnerabilities|vulnerability overview|vulnerability characterization)$/i;
const VULN_END = /^(\d+(\.\d+)*\.?\s*)?(background|researcher)\b/i;
const BARE_CVE = /^CVE-\d{4}-\d+$/;

function compactVulns(lines) {
  const out = [];
  let inVulns = false, cur = null, metrics = [];
  const flush = () => {
    if (!cur) return;
    const m = metrics.join(' ').match(/(\d\.\d) \| (\d+(\.\d)?) \| (NONE|LOW|MEDIUM|HIGH|CRITICAL)/);
    out.push(m ? `${cur}: CVSS v${m[1]} ${m[2]} ${m[4]}` : cur);
    cur = null; metrics = [];
  };
  for (const l of lines) {
    if (!inVulns) {
      out.push(l);
      if (VULN_START.test(l)) { inVulns = true; out.push('(Compact list: CVE and CVSS only, descriptions omitted for length.)'); }
      continue;
    }
    if (VULN_END.test(l)) { flush(); inVulns = false; out.push(l); continue; }
    if (BARE_CVE.test(l)) { flush(); cur = l; continue; }
    if (cur) { metrics.push(l); continue; }
    // Formato antiguo: se quedan los títulos 3.2.x y las frases con CVE/CVSS
    if (/^\d+(\.\d+)+\s/.test(l) || /CVE-\d{4}-\d+|CVSS/.test(l)) out.push(l);
  }
  flush();
  return out.join('\n');
}

function urlFor(id) {
  const slug = id.toLowerCase();
  const kind = slug.startsWith('icsma') ? 'ics-medical-advisories' : 'ics-advisories';
  return `https://www.cisa.gov/news-events/${kind}/${slug}`;
}

function readSample() {
  const rows = fs.readFileSync(path.join(ROOT, 'data', 'clean', 'muestra.csv'), 'utf8').trim().split(/\r?\n/).slice(1);
  return rows.map(r => r.split(',')[0]);
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const ids = process.argv.length > 2 ? process.argv.slice(2) : readSample();
  const log = ['advisory_number,http,chars,compact,removed_lines,removed_text'];
  for (const id of ids) {
    const htmlPath = path.join(HTML_DIR, id.toLowerCase() + '.html');
    let status = 'cache';
    if (!fs.existsSync(htmlPath)) {
      const res = await fetch(urlFor(id), { headers: { 'User-Agent': 'Mozilla/5.0 (research project)' } });
      status = res.status;
      if (!res.ok) { log.push(`${id},${status},0,0,0,`); console.log(id, status); await sleep(1000); continue; }
      fs.writeFileSync(htmlPath, await res.text());
      await sleep(1000); // ser amable con cisa.gov
    }
    const { text, removed, compact } = clean(htmlToLines(fs.readFileSync(htmlPath, 'utf8')), id);
    fs.writeFileSync(path.join(TXT_DIR, id + '.txt'), PROMPT + text + '\n');
    log.push(`${id},${status},${text.length},${compact ? 1 : 0},${removed.length},"${removed.join(' || ').replace(/"/g, "'")}"`);
    console.log(id, status, text.length + ' chars', compact ? 'COMPACTO' : '', removed.length + ' quitadas');
  }
  const logPath = path.join(TXT_DIR, '_log.csv');
  fs.writeFileSync(logPath, log.join('\n') + '\n');
})();
