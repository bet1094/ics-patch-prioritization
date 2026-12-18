// run_ai.mjs
// Envía cada aviso de la muestra (prompt v1 + texto) a Claude y a ChatGPT por API
// y guarda las respuestas en data/clean/ai_labels_api.csv.
//
// Requisitos (una vez):  npm install @anthropic-ai/sdk openai
// Claves en el archivo .env de la raíz del proyecto (NO compartirlo):
//   ANTHROPIC_API_KEY=...
//   OPENAI_API_KEY=...
//
// Uso:
//   node --env-file=.env scripts/run_ai.mjs --test     (solo 1 aviso, para probar)
//   node --env-file=.env scripts/run_ai.mjs            (los 100; salta los ya hechos)
//
// Cada aviso va en una petición nueva (equivale a "un chat nuevo por aviso").
// Sin búsqueda web: no se activa ninguna herramienta.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Anthropic from '@anthropic-ai/sdk';
import OpenAI from 'openai';

// Modelos (fijados para la prueba; el ID exacto que responde la API se guarda en cada fila)
const CLAUDE_MODEL = 'claude-opus-4-8';
const OPENAI_MODEL = process.env.OPENAI_MODEL || 'gpt-5.5';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const TXT_DIR = path.join(ROOT, 'data', 'clean', 'advisory_texts');
const OUT = path.join(ROOT, 'data', 'clean', 'ai_labels_api.csv');
const HEADER = 'advisory_number,proveedor,modelo,fecha,prioridad,explotacion_activa,accion,respuesta_completa';

const anthropic = new Anthropic();   // lee ANTHROPIC_API_KEY
const openai = new OpenAI();         // lee OPENAI_API_KEY

const csv = s => `"${String(s ?? '').replace(/"/g, '""')}"`;

function parse(text) {
  const p = text.match(/PRIORITY:\s*(urgent|high|medium|low)/i);
  const e = text.match(/ACTIVELY_EXPLOITED:\s*(yes|no)/i);
  const a = text.match(/ACTION:\s*([\s\S]*)/i);
  return {
    prioridad: p ? p[1].toLowerCase() : '',
    explotacion: e ? e[1].toLowerCase() : '',
    accion: a ? a[1].trim().replace(/\s+/g, ' ') : '',
  };
}

async function askClaude(prompt) {
  const msg = await anthropic.messages.create({
    model: CLAUDE_MODEL,
    max_tokens: 1024,
    messages: [{ role: 'user', content: prompt }],
  });
  if (msg.stop_reason === 'refusal') return { model: msg.model, text: 'REFUSAL' };
  const text = msg.content.filter(b => b.type === 'text').map(b => b.text).join('\n');
  return { model: msg.model, text };
}

async function askOpenAI(prompt) {
  const res = await openai.responses.create({ model: OPENAI_MODEL, input: prompt });
  return { model: res.model, text: res.output_text };
}

const PROVIDERS = [
  { name: 'anthropic', ask: askClaude },
  { name: 'openai', ask: askOpenAI },
];

// Orden de la muestra
const ids = fs.readFileSync(path.join(ROOT, 'data', 'clean', 'muestra.csv'), 'utf8')
  .trim().split(/\r?\n/).slice(1).map(r => r.split(',')[0]);
const todo = process.argv.includes('--test') ? ids.slice(0, 1) : ids;

// Reanudar: no repetir lo que ya está guardado
if (!fs.existsSync(OUT)) fs.writeFileSync(OUT, HEADER + '\n');
const done = new Set(fs.readFileSync(OUT, 'utf8').split(/\r?\n/).slice(1)
  .filter(Boolean).map(l => l.split(',').slice(0, 2).join('|')));

const fecha = new Date().toISOString().slice(0, 10);
let n = 0;
for (const id of todo) {
  const prompt = fs.readFileSync(path.join(TXT_DIR, id + '.txt'), 'utf8');
  for (const p of PROVIDERS) {
    if (done.has(`${id}|${p.name}`)) continue;
    try {
      const { model, text } = await p.ask(prompt);
      const r = parse(text);
      fs.appendFileSync(OUT, [id, p.name, model, fecha, r.prioridad, r.explotacion,
        csv(r.accion), csv(text)].join(',') + '\n');
      n++;
      console.log(`${id} ${p.name} (${model}): ${r.prioridad || '¿?'} / ${r.explotacion || '¿?'}`);
    } catch (err) {
      console.log(`${id} ${p.name} ERROR: ${err.status ?? ''} ${err.message}`);
    }
  }
}
console.log(`Hecho: ${n} respuestas nuevas en ${path.relative(ROOT, OUT)}`);
