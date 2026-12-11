import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';
import type { SdsSessionState } from '../src/contracts/sdsContract.ts';
import { SDS_MISSIONS } from '../src/guided/sdsMissions.ts';
import { currentStep, missionVerified, newlyDone } from '../src/guided/shell/guidedTypes.ts';

const P = '/api/sase-data-secops';
const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'sase-data-secops', KMS_SANDBOX_FALLBACK: 'true', DLP_SANDBOX_FALLBACK: 'true' };

describe('guided missions', () => {
  it('has four missions, unique step ids and no short M-numbers in visitor copy', () => {
    assert.equal(SDS_MISSIONS.length, 4);
    const ids = SDS_MISSIONS.flatMap((m) => m.steps.map((s) => s.id));
    assert.equal(new Set(ids).size, ids.length);
    const copy = SDS_MISSIONS.flatMap((m) => [m.name, m.title, m.goal, m.lesson, ...m.steps.flatMap((s) => [s.label, s.where, s.actionLabel])]);
    for (const text of copy) assert.doesNotMatch(text, /\bM[1-4]\b/);
  });

  it('every step names who, role, where and a control to highlight', () => {
    for (const s of SDS_MISSIONS.flatMap((m) => m.steps)) assert.ok(s.who && s.role && s.where && s.focusIds.length > 0, s.id);
  });

  it('running every step against the real API completes each mission in order, with the outcome the text promises', async () => {
    const app = createCloudRunApp({ env: ENV, kv: new MemoryKvAdapter({ labSlug: 'sase-data-secops' }) });
    const sid = 'sess_guided_walk';
    const headers = { 'Content-Type': 'application/json', 'X-Session-Id': sid };
    const post = async (path: string, body: object) => {
      const res = await app.request(`http://localhost:6187${P}${path}`, { method: 'POST', headers, body: JSON.stringify({ session_id: sid, ...body }) });
      return { status: res.status, json: (await res.json()) as any };
    };
    const get = async () => (await (await app.request(`http://localhost:6187${P}/state?session=${sid}`, { headers })).json()) as SdsSessionState;
    const expected: Record<string, string> = {
      'sase-byod': '403 ACCESS_DENIED',
      'sase-shadow': '200 NXDOMAIN',
      'sase-managed': '200 ACCESS_GRANTED',
      'sase-github': '200 NOERROR',
      'dlp-key': '403 DLP_SECRET_DETECTED',
      'dlp-bi': '200 TOKENS_ONLY',
      'soc-lagos': '200 SESSION_ISSUED',
      'soc-retry': '403 WAF_ASN_BLOCKED',
      'soc-tyler': '200 OK'
    };

    for (const mission of SDS_MISSIONS) {
      await post('/reset', {});
      const completed = new Set<string>();
      for (const step of mission.steps) {
        assert.equal(currentStep(mission, completed)?.id, step.id);
        assert.equal(step.isDone(await get()), false, `${step.id} must not be done before it runs`);
        const run = step.run;
        let path = '';
        let body: Record<string, unknown> = {};
        const state = await get();
        switch (run.type) {
          case 'policy': path = '/policy'; body = { policies: run.patch }; break;
          case 'keyScope': path = '/vault/scope'; body = { keyScope: run.keyScope }; break;
          case 'access': path = '/sase/access'; body = { device: run.device }; break;
          case 'dns': path = '/sase/dns'; body = { device: run.device, query: run.query }; break;
          case 'kyc': path = '/dlp/kyc'; body = { fixtureId: run.fixtureId }; break;
          case 'dataset': path = '/bi/dataset'; break;
          case 'erasure': path = '/vault/erasure'; body = { tenantId: run.tenantId }; break;
          case 'readTenants': path = '/vault/read'; break;
          case 'tyler': path = '/auth/tyler'; body = { actionId: run.actionId }; break;
          case 'actor': path = '/auth/actor'; body = { actionId: run.actionId }; break;
          case 'shred': path = '/vault/shred'; body = { erasureId: state.erasures.find((e) => e.tenantId === run.tenantId && e.status === 'PENDING_DPO')!.id }; break;
          case 'story': path = '/soar/run'; body = { alertId: state.alerts.find((a) => a.ruleId === run.ruleId && a.status === 'NEW')!.id }; break;
        }
        const res = await post(path, body);
        if (expected[step.id]) assert.equal(`${res.json.httpStatus ?? res.status} ${res.json.outcomeCode}`, expected[step.id], `${step.id} matches the mission text`);
        const add = newlyDone(mission, await get(), completed);
        assert.deepEqual(add, [step.id], `${step.id} is done right after it runs`);
        add.forEach((id) => completed.add(id));
      }
      assert.ok(missionVerified(mission, completed), `${mission.id} verified`);
    }
    const final = await get();
    assert.ok(final.missionAudit.m4.passed);
  });
});
