import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDecisionEvent, emitDecisionEvent } from '../services/telemetry/decisionEvent.ts';

const base = { type: 'dlp.decided', system: 'sds-engine', action: '/dlp/kyc', sessionId: 's1', traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01' };

test('409 is a deny with warn severity and the trace id', () => {
  const e = buildDecisionEvent({ ...base, httpStatus: 409, outcomeCode: 'EVIDENCE_DRIFT_MISMATCH' });
  assert.equal(e.decision, 'deny');
  assert.equal(e.severity, 'warn');
  assert.equal(e.trace_id, '0af7651916cd43dd8448eb211c80319c');
});

test('emits one JSON line only on Cloud Run and carries no extra fields', () => {
  const lines: string[] = [];
  const e = buildDecisionEvent({ ...base, httpStatus: 200, outcomeCode: 'ADMITTED' });
  emitDecisionEvent(e, {}, (l) => lines.push(l));
  assert.equal(lines.length, 0);
  emitDecisionEvent(e, { K_SERVICE: 'x' }, (l) => lines.push(l));
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.afi_event.schema, 'afi.event/v1');
  assert.equal(parsed.afi_event.decision, 'allow');
});

test('exports one OTLP log to Grafana when configured, never throws when the export fails', async () => {
  const calls: { url: string; init: RequestInit }[] = [];
  const e = buildDecisionEvent({ ...base, httpStatus: 409, outcomeCode: 'X' });
  await emitDecisionEvent(e, { K_SERVICE: 'x', OTLP_ENDPOINT: 'https://otlp.example/otlp/', OTLP_AUTH_HEADER: 'Basic abc' }, () => {}, (async (url: string, init: RequestInit) => { calls.push({ url, init }); return new Response('{}'); }) as unknown as typeof fetch);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://otlp.example/otlp/v1/logs');
  const body = JSON.parse(String(calls[0].init.body));
  const rec = body.resourceLogs[0].scopeLogs[0].logRecords[0];
  assert.equal(JSON.parse(rec.body.stringValue).schema, 'afi.event/v1');
  assert.equal((calls[0].init.headers as Record<string, string>).Authorization, 'Basic abc');
  await emitDecisionEvent(e, { K_SERVICE: 'x', OTLP_ENDPOINT: 'https://otlp.example/otlp' }, () => {}, (async () => { throw new Error('boom'); }) as unknown as typeof fetch);
  const none: string[] = [];
  await emitDecisionEvent(e, { K_SERVICE: 'x' }, (l) => none.push(l), (async () => { throw new Error('should not be called'); }) as unknown as typeof fetch);
  assert.equal(none.length, 1);
});
