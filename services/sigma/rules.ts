import type { SigmaRuleId } from '../../src/contracts/sdsContract.ts';
import type { SigmaCorrelation, SigmaRule } from './engine.ts';

const logsource = { product: 'fincore', service: 'identity_proxy' };

export const BASE_RULES: SigmaRule[] = [
  {
    title: 'Failed interactive login',
    id: '6b1e9f8c-3a7d-4c11-9a52-0d1f7e3b2a01',
    name: 'failed_login',
    status: 'stable',
    level: 'high',
    logsource,
    detection: { selection: { action: 'login', outcome: 'failure' }, condition: 'selection' }
  },
  {
    title: 'Successful interactive login',
    id: '0c4d2b7e-8f3a-4e19-b6c5-2a9d1e7f3c02',
    name: 'successful_login',
    status: 'stable',
    level: 'high',
    logsource,
    detection: { selection: { action: 'login', outcome: 'success' }, condition: 'selection' }
  },
  {
    title: 'Canary file accessed',
    id: '9e7a3c1d-2b5f-4d8e-a1c6-7f0b3e9d2c03',
    name: 'canary_access',
    status: 'stable',
    level: 'critical',
    logsource,
    detection: {
      selection: { action: 'file_read', 'object|contains': 'canary' },
      filter_honeypot_admin: { user: 'svc-canary-monitor@fincore.example' },
      condition: 'selection and not filter_honeypot_admin'
    },
    tags: ['attack.collection', 'attack.t1005']
  }
];

export const CORRELATIONS: Record<Exclude<SigmaRuleId, 'CANARY_ACCESS'>, SigmaCorrelation> = {
  CREDENTIAL_STUFFING: {
    title: 'Credential stuffing: >=10 failed logins from one source in 5m',
    id: '3f8b6d2a-1c9e-4a7f-b5d3-8e2c0a6f4b04',
    level: 'high',
    correlation: { type: 'event_count', rules: ['failed_login'], 'group-by': ['src_ip'], timespan: '5m', condition: { gte: 10 } }
  },
  IMPOSSIBLE_TRAVEL: {
    title: 'Impossible travel: one user, logins from >=2 countries in 60m',
    id: '7a2c9e4f-5d1b-4f6a-8c3e-1b9d7f2a5e05',
    level: 'critical',
    correlation: { type: 'value_count', rules: ['successful_login'], 'group-by': ['user'], timespan: '60m', condition: { field: 'geo_country', gte: 2 } }
  }
};

export const RULE_CATALOG: Array<{ id: SigmaRuleId; title: string; level: 'high' | 'critical'; definition: SigmaRule | SigmaCorrelation }> = [
  { id: 'IMPOSSIBLE_TRAVEL', title: CORRELATIONS.IMPOSSIBLE_TRAVEL.title, level: 'critical', definition: CORRELATIONS.IMPOSSIBLE_TRAVEL },
  { id: 'CREDENTIAL_STUFFING', title: CORRELATIONS.CREDENTIAL_STUFFING.title, level: 'high', definition: CORRELATIONS.CREDENTIAL_STUFFING },
  { id: 'CANARY_ACCESS', title: BASE_RULES[2].title, level: 'critical', definition: BASE_RULES[2] }
];
