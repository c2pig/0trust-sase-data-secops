/**
 * Minimal real Sigma evaluator: Sigma detection rules (field|modifier selections + boolean conditions)
 * and Sigma v2 correlation rules (event_count, value_count) over a sliding timespan.
 */
export type SigmaValue = string | number | boolean;
export type SigmaSelection = Record<string, SigmaValue | SigmaValue[]>;

export interface SigmaRule {
  title: string;
  id: string;
  name: string;
  status: 'stable' | 'test';
  level: 'high' | 'critical';
  logsource: { product: string; service: string };
  detection: Record<string, SigmaSelection | string> & { condition: string };
  tags?: string[];
}

export interface SigmaCorrelation {
  title: string;
  id: string;
  level: 'high' | 'critical';
  correlation: {
    type: 'event_count' | 'value_count';
    rules: string[];
    'group-by': string[];
    timespan: string;
    condition: { gte: number; field?: string };
  };
}

export type LogEvent = Record<string, unknown> & { at: string };

function matchValue(actual: unknown, modifier: string | undefined, expected: SigmaValue): boolean {
  if (actual === undefined || actual === null) return false;
  const a = String(actual).toLowerCase();
  const e = String(expected).toLowerCase();
  switch (modifier) {
    case 'contains':
      return a.includes(e);
    case 'startswith':
      return a.startsWith(e);
    case 'endswith':
      return a.endsWith(e);
    case 're':
      return new RegExp(String(expected)).test(String(actual));
    case undefined:
      return a === e;
    default:
      throw new Error(`UNSUPPORTED_SIGMA_MODIFIER:${modifier}`);
  }
}

/** A selection map matches when every field matches (AND); list values match on any element (OR). */
export function matchSelection(event: LogEvent, sel: SigmaSelection): boolean {
  return Object.entries(sel).every(([key, expected]) => {
    const [field, modifier] = key.split('|');
    const values = Array.isArray(expected) ? expected : [expected];
    return values.some((v) => matchValue(event[field], modifier, v));
  });
}

/** Condition grammar: identifiers, `and`, `or`, `not`, parentheses. */
export function evaluateCondition(condition: string, resolve: (id: string) => boolean): boolean {
  const tokens = condition.match(/\(|\)|[A-Za-z0-9_*]+/g) ?? [];
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];
  const parseOr = (): boolean => {
    let v = parseAnd();
    while (peek() === 'or') {
      next();
      const r = parseAnd();
      v = v || r;
    }
    return v;
  };
  const parseAnd = (): boolean => {
    let v = parseNot();
    while (peek() === 'and') {
      next();
      const r = parseNot();
      v = v && r;
    }
    return v;
  };
  const parseNot = (): boolean => {
    if (peek() === 'not') {
      next();
      return !parseNot();
    }
    return parseAtom();
  };
  const parseAtom = (): boolean => {
    const t = next();
    if (t === '(') {
      const v = parseOr();
      if (next() !== ')') throw new Error('SIGMA_CONDITION_UNBALANCED');
      return v;
    }
    if (!t) throw new Error('SIGMA_CONDITION_UNEXPECTED_END');
    return resolve(t);
  };
  const result = parseOr();
  if (i !== tokens.length) throw new Error('SIGMA_CONDITION_TRAILING_TOKENS');
  return result;
}

export function matchRule(event: LogEvent, rule: SigmaRule): boolean {
  const { condition, ...selections } = rule.detection;
  return evaluateCondition(condition, (id) => {
    const sel = selections[id];
    if (!sel || typeof sel === 'string') throw new Error(`SIGMA_UNKNOWN_SELECTION:${id}`);
    return matchSelection(event, sel);
  });
}

export function parseTimespanMs(span: string): number {
  const m = /^(\d+)([smhd])$/.exec(span);
  if (!m) throw new Error(`SIGMA_BAD_TIMESPAN:${span}`);
  return Number(m[1]) * { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as 's' | 'm' | 'h' | 'd'];
}

export interface CorrelationHit {
  groupKey: string;
  group: Record<string, unknown>;
  value: number;
  events: LogEvent[];
}

/** Evaluate a correlation rule over events; window = [latest - timespan, latest] per group. */
export function evaluateCorrelation(events: LogEvent[], corr: SigmaCorrelation, baseRules: SigmaRule[]): CorrelationHit[] {
  const bases = baseRules.filter((r) => corr.correlation.rules.includes(r.name));
  const matched = events.filter((e) => bases.some((r) => matchRule(e, r)));
  const span = parseTimespanMs(corr.correlation.timespan);
  const groups = new Map<string, LogEvent[]>();
  for (const e of matched) {
    const key = corr.correlation['group-by'].map((f) => String(e[f])).join('|');
    groups.set(key, [...(groups.get(key) ?? []), e]);
  }
  const hits: CorrelationHit[] = [];
  for (const [groupKey, list] of groups) {
    const sorted = [...list].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
    const latest = Date.parse(sorted[sorted.length - 1].at);
    const windowed = sorted.filter((e) => latest - Date.parse(e.at) <= span);
    const value =
      corr.correlation.type === 'event_count'
        ? windowed.length
        : new Set(windowed.map((e) => String(e[corr.correlation.condition.field ?? '']))).size;
    if (value >= corr.correlation.condition.gte) {
      const group: Record<string, unknown> = {};
      corr.correlation['group-by'].forEach((f) => (group[f] = windowed[0][f]));
      hits.push({ groupKey, group, value, events: windowed });
    }
  }
  return hits;
}

/** Render a rule as Sigma YAML (display only). */
export function toSigmaYaml(obj: unknown, indent = 0): string {
  const pad = '  '.repeat(indent);
  if (Array.isArray(obj)) return obj.map((v) => `${pad}- ${typeof v === 'object' ? `\n${toSigmaYaml(v, indent + 1)}` : String(v)}`).join('\n');
  if (obj && typeof obj === 'object') {
    return Object.entries(obj as Record<string, unknown>)
      .map(([k, v]) => {
        if (Array.isArray(v)) return v.every((x) => typeof x !== 'object') ? `${pad}${k}:\n${v.map((x) => `${pad}  - ${String(x)}`).join('\n')}` : `${pad}${k}:\n${toSigmaYaml(v, indent + 1)}`;
        if (v && typeof v === 'object') return `${pad}${k}:\n${toSigmaYaml(v, indent + 1)}`;
        return `${pad}${k}: ${String(v)}`;
      })
      .join('\n');
  }
  return `${pad}${String(obj)}`;
}
