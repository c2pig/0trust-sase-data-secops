/**
 * Decision event (J09, afi.event/v1 compatible). One JSON line per decision on Cloud Run stdout; the platform log sink
 * (managed-infrastructure foundation/telemetry.tf) routes lines with jsonPayload.afi_event.schema to BigQuery and the
 * Grafana log dashboards read the same body. It carries ids, codes and a digest only: no tokens, payloads or emails.
 */
export const EVENT_SCHEMA = 'afi.event/v1';

export interface DecisionEvent {
  schema: typeof EVENT_SCHEMA;
  event_id: string;
  at: string;
  lab: 'sase-data-secops';
  trace_id: string;
  session_id: string;
  type: string;
  system: string;
  action: string;
  decision: 'allow' | 'deny' | 'error';
  reason_code: string;
  severity: 'info' | 'warn' | 'critical';
  outcome: string;
  http_status: number;
}

export function buildDecisionEvent(input: { type: string; system: string; action: string; sessionId: string; traceparent: string; httpStatus: number; outcomeCode: string }): DecisionEvent {
  const { httpStatus: s } = input;
  const decision = s >= 500 ? 'error' : s >= 400 ? 'deny' : 'allow';
  return {
    schema: EVENT_SCHEMA,
    event_id: crypto.randomUUID(),
    at: new Date().toISOString(),
    lab: 'sase-data-secops',
    trace_id: input.traceparent.split('-')[1] ?? '',
    session_id: input.sessionId,
    type: input.type,
    system: input.system,
    action: input.action,
    decision,
    reason_code: input.outcomeCode,
    severity: decision === 'error' ? 'critical' : decision === 'deny' ? 'warn' : 'info',
    outcome: input.outcomeCode,
    http_status: s
  };
}

export interface EmitEnv { K_SERVICE?: string; OTLP_ENDPOINT?: string; OTLP_AUTH_HEADER?: string; OTLP_FLUSH_TIMEOUT_MS?: string; OTEL_SERVICE_NAME?: string }

/** Best-effort OTLP log export to Grafana. Never throws, bounded by a timeout, and never evidence (the same line also goes to stdout). */
export async function exportDecisionEvent(e: DecisionEvent, env: EmitEnv, fetchImpl: typeof fetch = fetch): Promise<void> {
  const endpoint = env.OTLP_ENDPOINT?.trim();
  if (!endpoint) return;
  const sev = e.severity === 'critical' ? [21, 'FATAL'] : e.severity === 'warn' ? [13, 'WARN'] : [9, 'INFO'];
  const t = `${Date.parse(e.at)}000000`;
  const str = (key: string, v: string) => ({ key, value: { stringValue: v } });
  const payload = {
    resourceLogs: [{
      resource: { attributes: [str('service.name', env.OTEL_SERVICE_NAME || `zerotrust-lab-${e.lab}`), str('0trust.lab', e.lab), str('0trust.layer', 'engine')] },
      scopeLogs: [{
        scope: { name: '0trust.decision', version: '1.0.0' },
        logRecords: [{
          timeUnixNano: t, observedTimeUnixNano: t, severityNumber: sev[0], severityText: sev[1], traceId: e.trace_id,
          body: { stringValue: JSON.stringify(e) },
          attributes: [str('event.name', 'afi.decision'), str('0trust.decision', e.decision), str('0trust.reason_code', e.reason_code), str('0trust.system', e.system), str('0trust.severity', e.severity)]
        }]
      }]
    }]
  };
  const ms = Number(env.OTLP_FLUSH_TIMEOUT_MS ?? 2500);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), Number.isFinite(ms) && ms > 0 ? ms : 2500);
  try {
    await fetchImpl(`${endpoint.replace(/\/$/, '')}/v1/logs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(env.OTLP_AUTH_HEADER ? { Authorization: env.OTLP_AUTH_HEADER } : {}) },
      body: JSON.stringify(payload), signal: ctl.signal
    });
  } catch { /* dropped: telemetry never fails a request */ } finally { clearTimeout(timer); }
}

export async function emitDecisionEvent(e: DecisionEvent, env: EmitEnv, log: (line: string) => void = (l) => console.log(l), fetchImpl: typeof fetch = fetch): Promise<void> {
  if (!env.K_SERVICE) return; // Cloud Run only; tests inject a logger through the env guard.
  const severity = e.severity === 'critical' ? 'CRITICAL' : e.severity === 'warn' ? 'WARNING' : 'INFO';
  log(JSON.stringify({ severity, message: `afi.event ${e.type} ${e.reason_code}`, afi_event: e }));
  await exportDecisionEvent(e, env, fetchImpl);
}
