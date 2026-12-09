// Independent implementation of CEM evidence format v1, written
// from docs/03-evidence-spec.md only. Node 22, built-in crypto only.
// Usage: node check.mjs [vector-dir]
import { createHash, createPublicKey, createPrivateKey, sign as edSign, verify as edVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';

import { fileURLToPath } from 'node:url';
const VEC = process.argv[2] || fileURLToPath(new URL('../../testvectors/v1', import.meta.url));
// Raw bytes -> string. Strict UTF-8, and keep a BOM (4.2 says it is not trimmed).
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const readBytes = (p) => readFileSync(join(VEC, p));
const readText = (p) => utf8.decode(readBytes(p));

let nPass = 0, nFail = 0;
const failures = [];
function check(name, computed, exp) {
  const ok = computed === exp;
  ok ? nPass++ : nFail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
  if (!ok) { failures.push(name); console.log(`      computed: ${computed}\n      expected: ${exp}`); }
  return ok;
}

// Section 8.3 strict JSON
const MAXI = 2n ** 53n - 1n;
export function strictParse(text) {
  let i = 0;
  const err = (m) => { throw new Error(`strict JSON: ${m} at ${i}`); };
  const ws = () => { while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++; };
  function str() {
    const s = i; i++;
    while (i < text.length && text[i] !== '"') { if (text[i] === '\\') i++; i++; }
    if (i >= text.length) err('unterminated string');
    i++;
    return JSON.parse(text.slice(s, i));
  }
  function val() {
    ws();
    const c = text[i];
    if (c === '{') {
      i++; const o = {}; const seen = new Set(); ws();
      if (text[i] === '}') { i++; return o; }
      for (;;) {
        ws(); if (text[i] !== '"') err('key expected');
        const k = str(); if (seen.has(k)) err('duplicate key ' + JSON.stringify(k)); seen.add(k);
        ws(); if (text[i] !== ':') err(': expected'); i++;
        Object.defineProperty(o, k, { value: val(), enumerable: true, writable: true, configurable: true });
        ws(); if (text[i] === ',') { i++; continue; } if (text[i] === '}') { i++; return o; } err(', or } expected');
      }
    }
    if (c === '[') {
      i++; const a = []; ws();
      if (text[i] === ']') { i++; return a; }
      for (;;) { a.push(val()); ws(); if (text[i] === ',') { i++; continue; } if (text[i] === ']') { i++; return a; } err(', or ] expected'); }
    }
    if (c === '"') return str();
    for (const [lit, v] of [['true', true], ['false', false], ['null', null]]) if (text.startsWith(lit, i)) { i += lit.length; return v; }
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i, i + 400));
    if (!m) err('bad value');
    if (m[2] || m[3]) err('number with fraction or exponent');
    const b = BigInt(m[0]); if (b > MAXI || b < -MAXI) err('integer out of range');
    i += m[0].length; return Number(b);
  }
  const v = val(); ws(); if (i !== text.length) err('trailing data');
  return v;
}

// Section 2.2 canonical
function cmpCP(a, b) {
  const A = Array.from(a), B = Array.from(b);
  for (let i = 0; i < Math.min(A.length, B.length); i++) {
    const x = A[i].codePointAt(0), y = B[i].codePointAt(0);
    if (x !== y) return x < y ? -1 : 1;
  }
  return A.length === B.length ? 0 : A.length < B.length ? -1 : 1;
}
function canonStr(s) {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) throw new Error('lone surrogate');
    if (ch === '"') out += '\\"'; else if (ch === '\\') out += '\\\\';
    else if (cp === 8) out += '\\b'; else if (cp === 12) out += '\\f'; else if (cp === 10) out += '\\n';
    else if (cp === 13) out += '\\r'; else if (cp === 9) out += '\\t';
    else if (cp < 0x20) out += '\\u' + cp.toString(16).padStart(4, '0');
    else out += ch;
  }
  return out + '"';
}
function canon(v) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) throw new Error('number not allowed: ' + v); return Object.is(v, -0) ? '0' : String(v); }
  if (typeof v === 'string') return canonStr(v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).sort(cmpCP).map((k) => canonStr(k) + ':' + canon(v[k])).join(',') + '}';
  throw new Error('type not allowed: ' + typeof v);
}
const canonBytes = (v) => Buffer.from(canon(v), 'utf8');
const sha256 = (b) => createHash('sha256').update(b).digest();
function digest(kind, record) {
  return 'sha256:' + sha256(Buffer.concat([Buffer.from('cem/v1/' + kind, 'ascii'), Buffer.from([0]), canonBytes(record)])).toString('hex');
}

// Section 3.2 / 3.3
const MP = Buffer.concat([Buffer.from('cem/v1/merkle', 'ascii'), Buffer.from([0])]);
function merkleRoot(ds) {
  if (ds.length === 0) return 'sha256:' + sha256(Buffer.concat([MP, Buffer.from([2])])).toString('hex');
  let lvl = ds.map((s) => sha256(Buffer.concat([MP, Buffer.from([0]), Buffer.from(s, 'ascii')])));
  while (lvl.length > 1) {
    const nx = [];
    for (let i = 0; i + 1 < lvl.length; i += 2) nx.push(sha256(Buffer.concat([MP, Buffer.from([1]), lvl[i], lvl[i + 1]])));
    if (lvl.length % 2) nx.push(lvl[lvl.length - 1]);
    lvl = nx;
  }
  return 'sha256:' + lvl[0].toString('hex');
}
const withDigest = (o) => ({ o, d: digest('observation', o) });
function cmpObs(a, b) {
  const ka = [a.o.observed_at, a.o.node, a.o.gpu ?? '', a.o.metric, a.o.value, a.d];
  const kb = [b.o.observed_at, b.o.node, b.o.gpu ?? '', b.o.metric, b.o.value, b.d];
  for (let i = 0; i < 6; i++) { const c = cmpCP(ka[i], kb[i]); if (c) return c; }
  return 0;
}
const sortObs = (arr) => [...arr].sort(cmpObs);

// Section 2.3 decimals
const DEC_RE = /^-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?$/;
const isNum = (v) => typeof v === 'string' && DEC_RE.test(v);
const p2s = (x) => (typeof x === 'number' ? String(x) : x);
function dParse(s) { const neg = s.startsWith('-'); const t = neg ? s.slice(1) : s; const [i, f = ''] = t.split('.'); return { m: (neg ? -1n : 1n) * BigInt(i + f), e: f.length }; }
function dAlign(a, b) { const e = Math.max(a.e, b.e); return [a.m * 10n ** BigInt(e - a.e), b.m * 10n ** BigInt(e - b.e), e]; }
function dFmt(m, e) {
  const neg = m < 0n; const s = (neg ? -m : m).toString().padStart(e + 1, '0');
  const ip = e ? s.slice(0, -e) : s; const fp = (e ? s.slice(-e) : '').replace(/0+$/, '');
  const out = ip.replace(/^0+(?=\d)/, '') + (fp ? '.' + fp : '');
  return out === '0' ? '0' : (neg ? '-' : '') + out;
}
const dCmp = (x, y) => { const [a, b] = dAlign(dParse(x), dParse(y)); return a < b ? -1 : a > b ? 1 : 0; };
const dSub = (x, y) => { const [a, b, e] = dAlign(dParse(x), dParse(y)); return dFmt(a - b, e); };
function dSum(list) { let acc = { m: 0n, e: 0 }; for (const s of list) { const [a, b, e] = dAlign(acc, dParse(s)); acc = { m: a + b, e }; } return dFmt(acc.m, acc.e); }
// 4.2 Values
const VAL_RE = /^([+-]?)([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE]([+-]?[0-9]+))?$/;
function sampleValue(txt) {
  if (txt === 'NaN' || txt === '+Inf' || txt === '-Inf' || txt === 'Inf') return { nonfinite: true };
  const m = VAL_RE.exec(txt);
  if (!m) return { unsupported: true };
  const exp = m[5] !== undefined ? parseInt(m[5], 10) : 0;
  if (Math.abs(exp) > 30) return { unsupported: true };
  const [ip, fp = ''] = m[2].split('.');
  let mant = BigInt((ip || '') + fp || '0'), scale = fp.length - exp;
  if (scale < 0) { mant *= 10n ** BigInt(-scale); scale = 0; }
  return { value: dFmt(m[1] === '-' ? -mant : mant, scale) };
}
function ratio(num, den) {
  const N = BigInt(num) * 10000n, D = BigInt(den);
  let q = N / D; const r = N % D;
  if (r * 2n > D || (r * 2n === D && q % 2n === 1n)) q += 1n;
  return dFmt(q, 4);
}
const isRatio = (s) => isNum(s) && !s.startsWith('-') && dCmp(s, '1') <= 0;

// Section 2.4
const TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
function tsSec(s) { if (typeof s !== 'string' || !TS_RE.test(s)) throw new Error('bad timestamp ' + s); const t = Date.parse(s); if (Number.isNaN(t) || new Date(t).toISOString().slice(0, 19) + 'Z' !== s) throw new Error('bad timestamp ' + s); return t / 1000; }
const secTs = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

// Section 4.2 adapter
const ADAPTER = { adapter: 'dcgm-prometheus', adapter_version: '0.1.0' };
const MAP = {
  DCGM_FI_DEV_SM_CLOCK: ['gpu.sm_clock', 'MHz'], DCGM_FI_DEV_MEM_CLOCK: ['gpu.mem_clock', 'MHz'],
  DCGM_FI_DEV_GPU_TEMP: ['gpu.temp', 'Cel'], DCGM_FI_DEV_POWER_USAGE: ['gpu.power', 'W'],
  DCGM_FI_DEV_ENFORCED_POWER_LIMIT: ['gpu.power_limit', 'W'], DCGM_FI_DEV_GPU_UTIL: ['gpu.util', '%'],
  DCGM_FI_DEV_FB_FREE: ['gpu.fb_free', 'MiB'], DCGM_FI_DEV_FB_USED: ['gpu.fb_used', 'MiB'],
  DCGM_FI_DEV_FB_RESERVED: ['gpu.fb_reserved', 'MiB'], DCGM_FI_DEV_XID_ERRORS: ['gpu.xid_last', 'code'],
  DCGM_FI_DEV_ECC_DBE_VOL_TOTAL: ['gpu.ecc_dbe_volatile', 'count'],
  DCGM_FI_DEV_UNCORRECTABLE_REMAPPED_ROWS: ['gpu.remapped_rows_uncorrectable', 'count'],
  DCGM_FI_DEV_ROW_REMAP_FAILURE: ['gpu.row_remap_failure', 'bool'],
  DCGM_FI_DEV_PCIE_REPLAY_COUNTER: ['gpu.pcie_replay', 'count'],
  DCGM_FI_DEV_NVLINK_BANDWIDTH_TOTAL: ['gpu.nvlink_bandwidth_total', 'count'],
};
const BLIND = {
  'dcgm-prometheus': [
    'Sees only what DCGM reports to the guest; cannot detect host-side substitution or a malicious hypervisor.',
    'No multi-node fabric, external storage or network quality.',
    'MIG is detected from exporter labels only; MIG-based capacity is outside the supported profile.',
  ],
};
const FB_FIELDS = { DCGM_FI_DEV_FB_FREE: 'free', DCGM_FI_DEV_FB_USED: 'used', DCGM_FI_DEV_FB_RESERVED: 'reserved' };
// step 3: name[{labels}] value [timestamp]; strict.
// 4.2 step 3 grammar:
//   line   = name [ "{" labels "}" ] WS value [ WS timestamp ]
//   labels = [WS] [ label *( [WS] "," [WS] label ) [WS] [","] [WS] ]
function parseSample(line) {
  const nm = /^[a-zA-Z_:][a-zA-Z0-9_:]*/.exec(line);
  if (!nm) return null;
  let i = nm[0].length; const labels = new Map();
  const skipWS = () => { while (line[i] === ' ' || line[i] === '\t') i++; };
  const readLabel = () => {
    const lm = /^[a-zA-Z_][a-zA-Z0-9_]*/.exec(line.slice(i));
    if (!lm) return false;
    i += lm[0].length;
    if (line[i] !== '=' || line[i + 1] !== '"') return false;
    i += 2;
    let val = '';
    for (;;) {
      if (i >= line.length) return false;
      const c = line[i];
      if (c === '\\') { const n = line[i + 1]; if (n === '\\') val += '\\'; else if (n === '"') val += '"'; else if (n === 'n') val += '\n'; else return false; i += 2; continue; }
      if (c === '"') { i++; break; }
      val += c; i++;
    }
    if (labels.has(lm[0])) return false; // repeated label name
    labels.set(lm[0], val);
    return true;
  };
  if (line[i] === '{') {
    i++; skipWS();
    if (line[i] !== '}') {
      if (!readLabel()) return null;
      for (;;) {
        skipWS();
        if (line[i] === '}') break;
        if (line[i] !== ',') return null;
        i++; skipWS();
        if (line[i] === '}') break;        // trailing comma
        if (!readLabel()) return null;
      }
    }
    i++; // past '}'
  }
  const m = /^[ \t]+([^ \t]+)(?:[ \t]+([^ \t]+))?$/.exec(line.slice(i));
  if (!m) return null;
  return { name: nm[0], labels, valueText: m[1] };
}
export function adapt(text, observedAt, nodeHint = null) {
  const report = { unparseable: [], skipped_no_node: [], skipped_nonfinite: [], skipped_unsupported: [], unmapped: new Set() };
  const samples = [];
  for (let line of text.split('\n')) {
    if (line.endsWith('\r')) line = line.slice(0, -1);
    line = line.replace(/^[ \t]+|[ \t]+$/g, '');
    if (line === '' || line.startsWith('#')) continue;
    const s = parseSample(line);
    if (!s) { report.unparseable.push(line); continue; }
    for (const [k, v] of [...s.labels]) if (v === '') s.labels.delete(k); // step 4: empty = absent
    if (!s.name.startsWith('DCGM_FI_')) continue;
    const h = s.labels.get('Hostname');
    const node = h !== undefined ? h : nodeHint;
    if (node === null || node === undefined) { report.skipped_no_node.push(line); continue; }
    samples.push({ ...s, line, node, raw: digest('raw-sample', { line }) });
  }
  const gpus = new Map(), drivers = new Map();
  for (const s of samples) {
    const dv = s.labels.get('DCGM_FI_DRIVER_VERSION');
    if (dv !== undefined) {
      if (!drivers.has(s.node)) drivers.set(s.node, new Map());
      if (!drivers.get(s.node).has(dv)) drivers.get(s.node).set(dv, s.raw);
    }
    if (s.labels.has('gpu')) {
      const k = JSON.stringify([s.node, s.labels.get('gpu')]);
      if (!gpus.has(k)) gpus.set(k, { node: s.node, gpu: s.labels.get('gpu'), uuid: s.labels.get('UUID') ?? null, firstRaw: s.raw, models: new Map(), migRaw: null, fbLines: { free: 0, used: 0, reserved: 0 }, fb: {} });
      const g = gpus.get(k);
      const mn = s.labels.get('modelName');
      if (mn !== undefined && !g.models.has(mn)) g.models.set(mn, s.raw);
      if (s.labels.has('GPU_I_ID') && g.migRaw === null) g.migRaw = s.raw;
    }
  }
  const mk = (f) => ({
    schema: 'cem.observation/1', source: { ...ADAPTER, class: f.cls ?? 'guest-observed' },
    node: f.node, gpu: f.gpu, gpu_uuid: f.gpu_uuid, metric: f.metric, unit: f.unit, definition: f.definition,
    value: f.value, observed_at: observedAt, raw_digest: f.raw, extra: {},
  });
  const out = [];
  for (const s of samples) {
    const map = MAP[s.name];
    if (!map) { report.unmapped.add(s.name); continue; }
    const v = sampleValue(s.valueText);
    if (v.nonfinite) { report.skipped_nonfinite.push(s.line); continue; }
    if (v.unsupported) { report.skipped_unsupported.push(s.line); continue; }
    const o = mk({ node: s.node, gpu: s.labels.get('gpu') ?? null, gpu_uuid: s.labels.get('UUID') ?? null, metric: map[0], unit: map[1], definition: `dcgm:${s.name}@1`, value: v.value, raw: s.raw });
    out.push(o);
    if (FB_FIELDS[s.name] && s.labels.has('gpu')) {
      const g = gpus.get(JSON.stringify([s.node, s.labels.get('gpu')])), f = FB_FIELDS[s.name];
      g.fbLines[f]++; // counts observations (skipped lines never reach here)
      if (!g.fb[f]) g.fb[f] = o;
    }
  }
  for (const g of gpus.values()) {
    const base = { node: g.node, gpu: g.gpu, gpu_uuid: g.uuid };
    for (const [model, raw] of g.models) out.push(mk({ ...base, metric: 'gpu.model', unit: 'label', definition: 'dcgm:label:modelName@1', value: model, raw }));
    out.push(mk({ ...base, metric: 'gpu.mig_mode', unit: 'bool', definition: 'dcgm:label:GPU_I_ID-present@1', value: g.migRaw ? '1' : '0', raw: g.migRaw ?? g.firstRaw }));
    if (g.fb.free && g.fb.used && g.fbLines.free <= 1 && g.fbLines.used <= 1 && g.fbLines.reserved <= 1) {
      const parts = [g.fb.free, g.fb.used, g.fb.reserved].filter(Boolean);
      out.push(mk({ ...base, cls: 'derived', metric: 'gpu.fb_total', unit: 'MiB', definition: 'derived:fb_free+fb_used+fb_reserved@1',
        value: dSum(parts.map((p) => p.value)), raw: digest('derived-inputs', parts.map((p) => p.raw_digest).sort(cmpCP)) }));
    }
  }
  for (const [node, dm] of drivers) for (const [v, raw] of dm)
    out.push(mk({ node, gpu: null, gpu_uuid: null, metric: 'node.driver_version', unit: 'label', definition: 'dcgm:label:DCGM_FI_DRIVER_VERSION@1', value: v, raw }));
  return { observations: out, report };
}

// Section 8.4 schemas (mini JSON Schema 2020-12 validator)
const SCHEMA_DIR = join(VEC, '..', '..', 'schemas');
const SCHEMAS = {};
for (const f of ['observation.schema.json', 'profile.schema.json', 'evaluation.schema.json', 'bundle.schema.json'])
  SCHEMAS[f] = JSON.parse(readFileSync(join(SCHEMA_DIR, f), 'utf8'));
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const jtype = (x) => (x === null ? 'null' : Array.isArray(x) ? 'array' : typeof x === 'number' ? (Number.isInteger(x) ? 'integer' : 'number') : typeof x);
function resolveRef(ref, file) {
  const [f, frag] = ref.split('#'); const ff = f || file; let sch = SCHEMAS[ff];
  if (!sch) throw new Error('unknown $ref ' + ref);
  if (frag) for (const part of frag.split('/').slice(1)) sch = sch[part.replace(/~1/g, '/').replace(/~0/g, '~')];
  return [sch, ff];
}
export function schemaErrors(schema, inst, file, path = '$', errs = []) {
  if (schema === true) return errs;
  if (schema === false) { errs.push(`${path}: false`); return errs; }
  if (schema.$ref) { const [sc, f] = resolveRef(schema.$ref, file); schemaErrors(sc, inst, f, path, errs); }
  const t = jtype(inst);
  if (schema.type) { const ts = [].concat(schema.type); if (!ts.some((x) => x === t || (x === 'number' && t === 'integer'))) errs.push(`${path}: type ${t} not ${ts}`); }
  if ('const' in schema && canon(schema.const) !== canon(inst)) errs.push(`${path}: const`);
  if (schema.enum && !schema.enum.some((e) => canon(e) === canon(inst))) errs.push(`${path}: enum`);
  if (t === 'string') {
    if (schema.minLength !== undefined && Array.from(inst).length < schema.minLength) errs.push(`${path}: minLength`);
    if (schema.pattern && !new RegExp(schema.pattern, 'u').test(inst)) errs.push(`${path}: pattern ${schema.pattern}`);
  }
  if (t === 'integer' || t === 'number') {
    if (schema.minimum !== undefined && inst < schema.minimum) errs.push(`${path}: minimum`);
    if (schema.maximum !== undefined && inst > schema.maximum) errs.push(`${path}: maximum`);
  }
  if (t === 'array') {
    if (schema.minItems !== undefined && inst.length < schema.minItems) errs.push(`${path}: minItems`);
    if (schema.maxItems !== undefined && inst.length > schema.maxItems) errs.push(`${path}: maxItems`);
    if (schema.uniqueItems && new Set(inst.map(canon)).size !== inst.length) errs.push(`${path}: uniqueItems`);
    const pre = schema.prefixItems || [];
    pre.forEach((ps, k) => { if (k < inst.length) schemaErrors(ps, inst[k], file, `${path}[${k}]`, errs); });
    if (schema.items !== undefined) for (let k = pre.length; k < inst.length; k++) schemaErrors(schema.items, inst[k], file, `${path}[${k}]`, errs);
  }
  if (t === 'object') {
    for (const r of schema.required || []) if (!Object.prototype.hasOwnProperty.call(inst, r)) errs.push(`${path}: missing ${r}`);
    if (schema.minProperties !== undefined && Object.keys(inst).length < schema.minProperties) errs.push(`${path}: minProperties`);
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(inst)) {
      if (Object.prototype.hasOwnProperty.call(props, k)) schemaErrors(props[k], v, file, `${path}.${k}`, errs);
      else if (schema.additionalProperties !== undefined) {
        if (schema.additionalProperties === false) errs.push(`${path}: additional member ${k}`);
        else schemaErrors(schema.additionalProperties, v, file, `${path}.${k}`, errs);
      }
    }
  }
  for (const sub of schema.allOf || []) schemaErrors(sub, inst, file, path, errs);
  if (schema.oneOf) { const n = schema.oneOf.filter((sub) => schemaErrors(sub, inst, file, path, []).length === 0).length; if (n !== 1) errs.push(`${path}: oneOf matched ${n}`); }
  if (schema.not && schemaErrors(schema.not, inst, file, path, []).length === 0) errs.push(`${path}: not`);
  if (schema.if) {
    const ok = schemaErrors(schema.if, inst, file, path, []).length === 0;
    if (ok && schema.then) schemaErrors(schema.then, inst, file, path, errs);
    if (!ok && schema.else) schemaErrors(schema.else, inst, file, path, errs);
  }
  return errs;
}
const conforms = (f, inst) => schemaErrors(SCHEMAS[f], inst, f);

// Section 5 profile validation
export function validateProfile(p) {
  const e = conforms('profile.schema.json', p);
  if (e.length) throw new Error('invalid profile: ' + e.slice(0, 3).join('; '));
  const ids = p.expectations.map((x) => x.id);
  if (new Set(ids).size !== ids.length) throw new Error('invalid profile: duplicate id');
  canon(p); // section 2 constraints (integers in range, no lone surrogates)
  return true;
}

// Section 6 evaluation
export const ENGINE = 'cem-eval/1';
const SUPPORTED = new Map([['h100-sxm-8x-dedicated', ['NVIDIA H100 80GB HBM3']]]);
const IDENTITY = new Set(['gpu_count_eq', 'gpu_model_in', 'mig_disabled', 'driver_version_in', 'sample_coverage_min']);
function coverageMetrics(ex) {
  const p = ex.params;
  switch (ex.rule) {
    case 'gpu_count_eq': case 'gpu_model_in': return ['gpu.model'];
    case 'mig_disabled': return ['gpu.mig_mode'];
    case 'driver_version_in': return ['node.driver_version'];
    case 'sample_coverage_min': return '*';
    case 'min_percentile': return p.when && p.when.metric !== p.metric ? [p.metric, p.when.metric] : [p.metric];
    default: return [p.metric];
  }
}
export function inScopeObs(profile, observations, window) {
  const s = tsSec(window.start), e = tsSec(window.end);
  const seen = new Set(), res = [];
  for (const o of observations) {
    if (!profile.scope.nodes.includes(o.node)) continue;
    const t = tsSec(o.observed_at);
    if (t < s || t >= e) continue;
    const w = withDigest(o);
    if (seen.has(w.d)) continue;
    seen.add(w.d); res.push(w);
  }
  return sortObs(res);
}
const gkey = (o) => JSON.stringify([o.node, o.gpu_uuid ?? '', o.gpu ?? '']);
const single = (o, reason) => ({ node: o.node, gpu: o.gpu, gpu_uuid: o.gpu_uuid, at: o.observed_at, metric: o.metric, value: o.value, n: null, ...(reason ? { reason } : {}) });
function groups(list) {
  const m = new Map();
  for (const w of list) {
    const k = gkey(w.o);
    if (!m.has(k)) m.set(k, { node: w.o.node, gpu: w.o.gpu ?? '', gpu_uuid: w.o.gpu_uuid ?? '', items: [] });
    m.get(k).items.push(w.o);
  }
  return [...m.values()].map((g) => ({ ...g, gpu: g.gpu === '' ? null : g.gpu, gpu_uuid: g.gpu_uuid === '' ? null : g.gpu_uuid }));
}
const gEntry = (g, metric, value, n, reason) => ({ node: g.node, gpu: g.gpu, gpu_uuid: g.gpu_uuid, at: null, metric, value, n, ...(reason ? { reason } : {}) });
function finish(entries) {
  const by = new Map();
  for (const e of entries) by.set(canon(e), e);
  const keys = [...by.keys()].sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
  return { count: keys.length, list: keys.slice(0, 20).map((k) => by.get(k)) };
}
function applyRule(ex, scope) {
  const p = ex.params; const V = [], C = []; let noQual = false;
  const of = (m) => scope.filter((w) => w.o.metric === m);
  switch (ex.rule) {
    case 'gpu_count_eq': {
      const by = new Map();
      for (const w of of('gpu.model')) { const k = JSON.stringify([w.o.node, w.o.observed_at]); if (!by.has(k)) by.set(k, new Set()); by.get(k).add(gkey(w.o)); }
      for (const [k, set] of by) { const [node, at] = JSON.parse(k); if (set.size !== p.count) V.push({ node, gpu: null, gpu_uuid: null, at, metric: 'gpu.count', value: String(set.size), n: null }); }
      break;
    }
    case 'gpu_model_in':
      for (const g of groups(of('gpu.model'))) {
        const cnt = new Map(); for (const o of g.items) cnt.set(o.value, (cnt.get(o.value) || 0) + 1);
        if (cnt.size === 1) { const [m] = cnt.keys(); if (!p.models.includes(m)) V.push(gEntry(g, 'gpu.model', m, g.items.length)); }
        else for (const [m, c] of cnt) C.push(gEntry(g, 'gpu.model', m, c, 'multiple_values'));
      }
      break;
    case 'mig_disabled': for (const w of of('gpu.mig_mode')) if (w.o.value !== '0') V.push(single(w.o)); break;
    case 'driver_version_in': for (const w of of('node.driver_version')) if (!p.versions.includes(w.o.value)) V.push(single(w.o)); break;
    case 'min_value': case 'max_value': case 'no_nonzero':
      for (const w of of(p.metric)) {
        if (!isNum(w.o.value)) { C.push(single(w.o, 'not_a_number')); continue; }
        const bad = ex.rule === 'min_value' ? dCmp(w.o.value, p2s(p.min)) < 0 : ex.rule === 'max_value' ? dCmp(w.o.value, p2s(p.max)) > 0 : dCmp(w.o.value, '0') !== 0;
        if (bad) V.push(single(w.o));
      }
      break;
    case 'min_percentile': {
      const vals = of(p.metric), when = p.when ? of(p.when.metric) : [];
      for (const w of vals) if (!isNum(w.o.value)) C.push(single(w.o, 'not_a_number'));
      for (const w of when) if (!isNum(w.o.value)) C.push(single(w.o, 'not_a_number'));
      const whenMax = new Map();
      for (const w of when) if (isNum(w.o.value)) { const k = gkey(w.o) + '|' + w.o.observed_at; const cur = whenMax.get(k); if (cur === undefined || dCmp(w.o.value, cur) > 0) whenMax.set(k, w.o.value); }
      let anyQual = false;
      for (const g of groups(vals)) {
        const q = g.items.filter((o) => isNum(o.value) && (!p.when || (whenMax.has(gkey(o) + '|' + o.observed_at) && dCmp(whenMax.get(gkey(o) + '|' + o.observed_at), p2s(p.when.gte)) >= 0)));
        if (!q.length) continue;
        anyQual = true;
        const sorted = q.map((o) => o.value).sort((a, b) => dCmp(a, b) || cmpCP(a, b));
        let rank = Number((BigInt(p.percentile) * BigInt(sorted.length) + 99n) / 100n); if (rank < 1) rank = 1;
        const v = sorted[rank - 1];
        if (dCmp(v, p2s(p.min)) < 0) V.push(gEntry(g, `${p.metric}.p${p.percentile}`, v, sorted.length));
      }
      if (vals.length > 0 && !anyQual) noQual = true;
      break;
    }
    case 'counter_increase_max':
      for (const g of groups(of(p.metric))) {
        let gc = g.items.filter((o) => !isNum(o.value)).map((o) => single(o, 'not_a_number'));
        if (!gc.length) {
          const vals = new Map(); for (const o of g.items) { if (!vals.has(o.observed_at)) vals.set(o.observed_at, new Set()); vals.get(o.observed_at).add(o.value); }
          gc = g.items.filter((o) => vals.get(o.observed_at).size > 1).map((o) => single(o, 'multiple_values'));
        }
        if (!gc.length) for (let i = 1; i < g.items.length; i++) if (dCmp(g.items[i].value, g.items[i - 1].value) < 0) { gc = [single(g.items[i], 'counter_decreased')]; break; }
        C.push(...gc);
        if (!gc.length) { const diff = dSub(g.items[g.items.length - 1].value, g.items[0].value); if (dCmp(diff, p2s(p.max)) > 0) V.push(gEntry(g, `${p.metric}.increase`, diff, g.items.length)); }
      }
      break;
    case 'sample_coverage_min': break;
  }
  return { V, C, noQual };
}
export function evaluate(profile, observations, window) {
  validateProfile(profile);
  const start = tsSec(window.start), end = tsSec(window.end);
  const interval = profile.sampling.interval_seconds;
  if (end - start < interval) throw new Error('window shorter than one interval');
  const nSlots = Math.floor((end - start) / interval);
  const slots = Array.from({ length: nSlots }, (_, i) => secTs(start + i * interval));
  const slotSet = new Set(slots);
  const nodes = profile.scope.nodes;
  const scope = inScopeObs(profile, observations, window);
  const aligned = scope.filter((w) => slotSet.has(w.o.observed_at));
  const observedModels = [...new Set(scope.filter((w) => w.o.metric === 'gpu.model').map((w) => w.o.value))].sort(cmpCP);
  const sp = profile.scope.supported_profile;
  let compat;
  if (!SUPPORTED.has(sp)) compat = { status: 'incompatible', reasons: [{ code: 'unknown_supported_profile', value: sp }] };
  else {
    const outside = observedModels.filter((m) => !SUPPORTED.get(sp).includes(m));
    if (outside.length) compat = { status: 'incompatible', reasons: outside.map((m) => ({ code: 'model_outside_profile', value: m })) };
    else if (!observedModels.length) compat = { status: 'unknown', reasons: [{ code: 'no_model_observed', value: null }] };
    else compat = { status: 'compatible', reasons: [] };
  }
  const coverage = {};
  for (const n of nodes) {
    const have = new Set(aligned.filter((w) => w.o.node === n).map((w) => w.o.observed_at));
    const gaps = []; let run = null;
    for (const sl of slots) {
      const e = secTs(tsSec(sl) + interval);
      if (!have.has(sl)) { if (run) run[1] = e; else run = [sl, e]; } else if (run) { gaps.push(run); run = null; }
    }
    if (run) gaps.push(run);
    coverage[n] = { expected: nSlots, received: have.size, gaps };
  }
  const results = [];
  for (const ex of profile.expectations) {
    const cm = coverageMetrics(ex);
    let minCnt = null;
    for (const n of nodes) {
      let cnt = 0;
      for (const sl of slots) {
        const here = aligned.filter((w) => w.o.node === n && w.o.observed_at === sl);
        if (cm === '*' ? here.length > 0 : cm.every((m) => here.some((w) => w.o.metric === m))) cnt++;
      }
      if (minCnt === null || cnt < minCnt) minCnt = cnt;
    }
    const cov = ratio(minCnt, nSlots);
    const inputs = cm === '*' ? scope : scope.filter((w) => cm.includes(w.o.metric));
    const req = ex.params.min_coverage !== undefined ? ex.params.min_coverage : profile.sampling.min_coverage;
    const { V, C, noQual } = applyRule(ex, scope);
    const calibrated = !IDENTITY.has(ex.rule);
    let st;
    if (compat.status === 'incompatible' && calibrated) st = ['indeterminate', 'incompatible_hardware'];
    else if (compat.status === 'unknown' && calibrated && inputs.length > 0) st = ['indeterminate', 'hardware_unconfirmed'];
    else if (C.length) st = ['indeterminate', 'conflicting_evidence'];
    else if (V.length) st = ['potential_discrepancy', null];
    else if (dCmp(cov, '0') === 0) st = ['unobserved', 'no_evidence'];
    else if (noQual) st = ['unobserved', 'no_qualifying_samples'];
    else if (dCmp(cov, req) < 0) st = ['unobserved', 'coverage_below_minimum'];
    else st = ['matched', null];
    const fv = finish(V), fc = finish(C);
    results.push({
      expectation_id: ex.id, rule: ex.rule, params: ex.params, origin: ex.origin, status: st[0], reason: st[1],
      coverage: cov, min_coverage: req, mismatch_count: fv.count, mismatches: fv.list, conflict_count: fc.count, conflicts: fc.list,
      inputs: { count: inputs.length, root: merkleRoot(inputs.map((w) => w.d)) },
      source_classes: [...new Set(inputs.map((w) => w.o.source.class))].sort(cmpCP),
    });
  }
  const summary = { matched: 0, potential_discrepancy: 0, unobserved: 0, indeterminate: 0 };
  for (const r of results) summary[r.status]++;
  return {
    schema: 'cem.evaluation/1', engine: ENGINE,
    profile: { id: profile.profile_id, version: profile.version, digest: digest('profile', profile) },
    window: { start: window.start, end: window.end },
    sampling: { interval_seconds: interval, expected_slots_per_node: nSlots },
    compatibility: { status: compat.status, reasons: compat.reasons, supported_profile: sp, observed_models: observedModels },
    coverage, results, summary,
  };
}

// Section 8.1 verifier
function validObservation(o) {
  if (conforms('observation.schema.json', o).length) return false;
  try { tsSec(o.observed_at); } catch { return false; } // 2.4: a real UTC instant
  return true;
}
const keyIdOf = (raw) => 'ed25519:' + sha256(raw).toString('hex');
const sigMsg = (bid) => Buffer.concat([Buffer.from('cem/v1/bundle-signature', 'ascii'), Buffer.from([0]), Buffer.from(bid, 'ascii')]);
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
export function verifyBundle(bytes, pubRaw, profile = null) {
  const res = []; const add = (name, ok, note) => res.push({ name, ok, note });
  let bundle;
  try {
    if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) throw new Error('byte-order mark');
    bundle = strictParse(utf8.decode(bytes)); add('8.3 input strictness', true);
  }
  catch (e) { add('8.3 input strictness', false, e.message); return { ok: false, res }; }
  const body = bundle.body;
  add('1 schema', body?.schema === 'cem.bundle/1');
  let bid = null; try { bid = digest('bundle', body); } catch (e) { /* invalid values */ }
  add('2 content id', bid !== null && bid === bundle.bundle_id);
  const kid = keyIdOf(pubRaw);
  add('3 key id', bundle.signature?.key_id === kid && body?.collector?.key_id === kid);
  let sigOk = false;
  const sv = bundle.signature?.value;
  if (bundle.signature?.alg === 'ed25519' && typeof sv === 'string' && B64_RE.test(sv) && typeof bundle.bundle_id === 'string') {
    const sig = Buffer.from(sv, 'base64');
    const pk = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: pubRaw.toString('base64url') }, format: 'jwk' });
    sigOk = sig.length === 64 && sig.toString('base64') === sv && edVerify(null, sigMsg(bundle.bundle_id), pk, sig);
  }
  add('4 signature', sigOk);
  add('5 metadata consistent', ['window', 'profile', 'engine'].every((k) => { try { return canon(body[k]) === canon(body.evaluation[k]); } catch { return false; } }));
  const inl = body?.observations?.inline;
  if (Array.isArray(inl)) {
    let ok6 = false; try { const ds = inl.map((o) => digest('observation', o)); ok6 = ds.length === body.observations.count && merkleRoot(ds) === body.observations.root; } catch { ok6 = false; }
    add('6 observations root', ok6);
    let ok7 = true, why = '';
    try {
      const ws = inl.map(withDigest);
      const s = tsSec(body.window.start), e = tsSec(body.window.end);
      for (let i = 0; i < ws.length; i++) {
        if (!validObservation(ws[i].o)) { ok7 = false; why = `record ${i} invalid`; break; }
        const t = tsSec(ws[i].o.observed_at);
        if (t < s || t >= e) { ok7 = false; why = `record ${i} outside window`; break; }
        if (profile && !profile.scope.nodes.includes(ws[i].o.node)) { ok7 = false; why = `record ${i} node out of scope`; break; }
        if (i > 0 && cmpObs(ws[i - 1], ws[i]) >= 0) { ok7 = false; why = `records ${i - 1},${i} not strictly increasing`; break; }
      }
    } catch (err) { ok7 = false; why = err.message; }
    add('7 observations well-formed', ok7, why);
  } else if (inl === null) { add('6 observations root', null, 'digests-only'); add('7 observations well-formed', null, 'digests-only'); }
  else { add('6 observations root', false, 'inline missing'); }
  if (profile) {
    add('8 profile digest', digest('profile', profile) === body?.profile?.digest);
    if (body?.engine !== ENGINE || !Array.isArray(inl)) add('9 results reproduce', null, 'skipped');
    else { let ok = false; try { ok = canon(evaluate(profile, inl, body.window)) === canon(body.evaluation); } catch (e) { ok = false; } add('9 results reproduce', ok); }
  }
  return { ok: res.every((r) => r.ok !== false), res };
}

// Structural diff helper
function deepDiff(a, b, path = '$', out = []) {
  if (canon(a) === canon(b)) return out;
  const t = (x) => (Array.isArray(x) ? 'array' : x === null ? 'null' : typeof x);
  if (t(a) !== t(b) || (t(a) !== 'object' && t(a) !== 'array')) { out.push(`${path}: mine=${canon(a)} ref=${canon(b)}`); return out; }
  if (t(a) === 'array') {
    if (a.length !== b.length) out.push(`${path}: length mine=${a.length} ref=${b.length}`);
    for (let i = 0; i < Math.min(a.length, b.length); i++) deepDiff(a[i], b[i], `${path}[${i}]`, out);
    return out;
  }
  for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
    if (!(k in a)) out.push(`${path}.${k}: missing in mine; ref=${canon(b[k])}`);
    else if (!(k in b)) out.push(`${path}.${k}: extra in mine: ${canon(a[k])}`);
    else deepDiff(a[k], b[k], `${path}.${k}`, out);
  }
  return out;
}

// Conformance test runner
const common = strictParse(readText('common.json'));
const pubRaw = Buffer.from(common.public_key_hex, 'hex');
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(common.test_key_seed_hex, 'hex')]), format: 'der', type: 'pkcs8' });
const sharedProfile = strictParse(readText('profile.json'));

console.log('== common.json');
const ce = common.canonical_example;
check('canonical_utf8', canon(ce.input), ce.canonical_utf8);
check(`canonical digest (kind "${ce.digest_kind}")`, digest(ce.digest_kind, ce.input), ce.digest);
for (let n = 0; n <= 5; n++) check(`merkle root n=${n}`, merkleRoot(common.merkle.leaves.slice(0, n)), common.merkle.roots[String(n)]);
check('profile_digest', digest('profile', sharedProfile), common.profile_digest);
check('key_id', keyIdOf(pubRaw), common.key_id);
check('seed -> public key', Buffer.from(createPublicKey(priv).export({ format: 'jwk' }).x, 'base64url').toString('hex'), common.public_key_hex);

const caseOut = {};
for (const c of ['a', 'b', 'c', 'd', 'e', 'f', 'g']) {
  const dir = `case-${c}`;
  const exp = strictParse(readText(`${dir}/expected.json`));
  const profile = strictParse(readText(join(dir, exp.profile)));
  console.log(`== case ${c.toUpperCase()}`);
  const first = readText(`${dir}/${exp.scrapes[0].file}`).split('\n').map((l) => l.replace(/\r$/, '').replace(/^[ \t]+|[ \t]+$/g, '')).find((l) => l && !l.startsWith('#') && parseSample(l));
  check(`${c}: first_sample_line`, first, exp.first_sample_line);
  check(`${c}: first_sample_raw_digest`, digest('raw-sample', { line: exp.first_sample_line }), exp.first_sample_raw_digest);
  const all = [];
  for (const s of exp.scrapes) {
    const r = adapt(readText(`${dir}/${s.file}`), s.observed_at, s.node_hint);
    const rp = r.report;
    const notes = Object.entries(rp).map(([k, v]) => [k, v instanceof Set ? [...v] : v]).filter(([, v]) => v.length).map(([k, v]) => `${k}=${v.length}${k === 'unmapped' ? '(' + v + ')' : ''}`);
    if (notes.length) console.log(`      ${s.file}: ${notes.join(' ')}`);
    all.push(...r.observations);
  }
  const scope = inScopeObs(profile, all, exp.window);
  check(`${c}: observation_count_all_scrapes`, all.length, exp.observation_count_all_scrapes);
  check(`${c}: observation_count_in_scope`, scope.length, exp.observation_count_in_scope);
  check(`${c}: first_in_scope_observation_digest`, scope[0]?.d, exp.first_in_scope_observation_digest);
  check(`${c}: in_scope_observations_root`, merkleRoot(scope.map((w) => w.d)), exp.in_scope_observations_root);
  const ev = evaluate(profile, all, exp.window);
  check(`${c}: summary`, canon(ev.summary), canon(exp.summary));
  const ok = check(`${c}: evaluation_canonical_sha256`, sha256(canonBytes(ev)).toString('hex'), exp.evaluation_canonical_sha256);
  const ref = strictParse(readText(`${dir}/evaluation.json`));
  check(`${c}: evaluation.json self-consistent`, sha256(canonBytes(ref)).toString('hex'), exp.evaluation_canonical_sha256);
  if (!ok) for (const d of deepDiff(ev, ref)) console.log('      DIFF ' + d);
  check(`${c}: my evaluation conforms to evaluation.schema.json`, conforms('evaluation.schema.json', ev).join('; '), '');
  check(`${c}: adapter observations conform to observation.schema.json`, all.filter((o) => conforms('observation.schema.json', o).length).length, 0);
  caseOut[c] = { exp, profile, all, scope, ev };
}

console.log('== case A bundle (8.1, 8.3)');
const A = caseOut.a;
const bundleBytes = readBytes('case-a/bundle.json');
{
  const v = verifyBundle(bundleBytes, pubRaw, A.profile);
  for (const r of v.res) check(`8.x ${r.name}${r.note ? ' (' + r.note + ')' : ''}`, String(r.ok), 'true');
  const b = strictParse(utf8.decode(bundleBytes));
  check('bundle_id == expected', b.bundle_id, A.exp.bundle_id);
  const resig = edSign(null, sigMsg(b.bundle_id), priv).toString('base64');
  check('re-sign with seed == expected.signature_b64', resig, A.exp.signature_b64);
  check('re-sign with seed == bundle.signature.value', resig, b.signature.value);
  // Rebuild the body from scratch (7.1, 7.5)
  const LIM = [
    'Guest-observed inputs: a customer-controlled agent cannot see facts unavailable to the guest or defeat a malicious host.',
    'The signature shows which collector key produced this bundle. It does not show that sources were truthful or that a provider fulfilled a contract.',
    'Missing evidence is reported as unobserved, never as matched.',
    'A potential discrepancy is not a finding of breach, fault or causation.',
    'The local chain can be rewritten by an attacker with root on the collector unless earlier bundle ids were checkpointed outside it.',
  ];
  const adapters = [...new Set(A.scope.map((w) => w.o.source.adapter))].sort(cmpCP);
  const rebuilt = {
    schema: 'cem.bundle/1', created_at: A.exp.created_at,
    collector: { id: A.exp.collector_id, software: 'cem-reference/0.1.0', key_id: keyIdOf(pubRaw) },
    profile: A.ev.profile, engine: ENGINE, window: A.exp.window,
    observations: { count: A.scope.length, root: merkleRoot(A.scope.map((w) => w.d)), inline: A.scope.map((w) => w.o) },
    evaluation: A.ev, source_classes: [...new Set(A.scope.map((w) => w.o.source.class))].sort(cmpCP),
    limitations: [...LIM, ...adapters.flatMap((a) => BLIND[a])], prev: null,
  };
  check('rebuilt body from scratch -> bundle_id', digest('bundle', rebuilt), A.exp.bundle_id);
  check('bundle.json conforms to bundle.schema.json', conforms('bundle.schema.json', b).join('; '), '');
}

console.log('== 8.1 #7 negative tests (tampered, re-hashed, re-signed)');
function reseal(mutate) {
  const b = strictParse(utf8.decode(bundleBytes));
  mutate(b.body.observations.inline);
  const ds = b.body.observations.inline.map((o) => digest('observation', o));
  b.body.observations.count = ds.length;
  b.body.observations.root = merkleRoot(ds); // in the order given
  b.bundle_id = digest('bundle', b.body);
  b.signature.value = edSign(null, sigMsg(b.bundle_id), priv).toString('base64');
  return Buffer.from(JSON.stringify(b), 'utf8');
}
const tampers = {
  'extra out-of-window observation': (inl) => inl.push({ ...structuredClone(inl[inl.length - 1]), observed_at: '2026-10-16T00:01:00Z' }),
  'duplicate observation': (inl) => inl.splice(6, 0, structuredClone(inl[5])),
  'inline order swapped': (inl) => { const t = inl[0]; inl[0] = inl[1]; inl[1] = t; },
};
for (const [name, fn] of Object.entries(tampers)) {
  const v = verifyBundle(reseal(fn), pubRaw, A.profile);
  const failed = v.res.filter((r) => r.ok === false).map((r) => r.name + (r.note ? ` [${r.note}]` : ''));
  check(`reject: ${name} -> failed checks: ${failed.join('; ')}`, String(v.ok), 'false');
}
console.log('== negative (a): inline observation with an extra member');
{
  const v = verifyBundle(reseal((inl) => { inl[3] = { ...inl[3], note: 'x' }; }), pubRaw, A.profile);
  const failed = v.res.filter((r) => r.ok === false).map((r) => r.name + (r.note ? ` [${r.note}]` : ''));
  check(`reject: extra member -> failed checks: ${failed.join('; ')}`, String(v.ok === false && failed.some((f) => f.startsWith('7 '))), 'true');
}
console.log('== negative (b): profile with sampling.tolerance_seconds');
{
  const bad = structuredClone(A.profile); bad.sampling.tolerance_seconds = 5;
  let refused = null; try { evaluate(bad, A.all, A.exp.window); refused = 'no'; } catch (e) { refused = e.message; }
  check(`engine refuses (${refused})`, refused !== 'no' && refused.startsWith('invalid profile'), true);
  const v = verifyBundle(bundleBytes, pubRaw, bad);
  const failed = v.res.filter((r) => r.ok === false).map((r) => r.name);
  check(`verify case-a bundle vs that profile -> failed: ${failed.join('; ')}`, canon(failed), canon(['8 profile digest', '9 results reproduce']));
}
console.log('== 8.3 negative tests');
{
  const txt = utf8.decode(bundleBytes);
  const variants = {
    'duplicate key': txt.replace('"schema": "cem.bundle/1"', '"schema": "cem.bundle/1", "schema": "cem.bundle/1"'),
    'fractional number': txt.replace(/"count": 145/, '"count": 145.0'),
    'integer beyond 2^53-1': txt.replace(/"count": 145/, '"count": 9007199254740993'),
    'unpadded base64 signature': txt.replace(/("value": ")([^"]*)==(")/, '$1$2$3'),
    'leading BOM': '\uFEFF' + txt,
  };
  for (const [name, t] of Object.entries(variants)) {
    if (t === txt) { check(`8.3 variant built: ${name}`, 'unchanged', 'changed'); continue; }
    const v = verifyBundle(Buffer.from(t, 'utf8'), pubRaw, A.profile);
    const failed = v.res.filter((r) => r.ok === false).map((r) => r.name + (r.note ? ` [${r.note}]` : ''));
    check(`reject: ${name} -> ${failed.join('; ')}`, String(v.ok), 'false');
  }
}

console.log(`\n${nPass} passed, ${nFail} failed${nFail ? ': ' + failures.join(' | ') : ''}`);
