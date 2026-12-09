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

export function emitDecisionEvent(e: DecisionEvent, env: { K_SERVICE?: string }, log: (line: string) => void = (l) => console.log(l)): void {
  if (!env.K_SERVICE) return; // Cloud Run only; tests inject a logger through the env guard.
  const severity = e.severity === 'critical' ? 'CRITICAL' : e.severity === 'warn' ? 'WARNING' : 'INFO';
  log(JSON.stringify({ severity, message: `afi.event ${e.type} ${e.reason_code}`, afi_event: e }));
}
