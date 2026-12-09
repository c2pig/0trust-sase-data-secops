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
