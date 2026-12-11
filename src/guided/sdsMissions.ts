import {
  PERSONAS,
  SEC_PERSONAS,
  type ActorActionId,
  type DeviceId,
  type DnsQuery,
  type KeyScope,
  type KycFixtureId,
  type SdsSessionState,
  type SigmaRuleId,
  type TenantId,
  type TylerActionId
} from '../contracts/sdsContract.ts';
import type { GuidedMissionBase, GuidedStepBase } from './shell/guidedTypes.ts';

export interface PolicyPatch {
  sase?: Partial<SdsSessionState['policies']['sase']>;
  data?: Partial<SdsSessionState['policies']['data']>;
  detection?: { enabled: Partial<Record<SigmaRuleId, boolean>> };
}

export type OpsGroupId = 'sase' | 'data' | 'auth';
export type SecTab = 'cf1' | 'vault' | 'soc' | 'activity';

export type SdsRun =
  | { type: 'policy'; patch: PolicyPatch }
  | { type: 'access'; device: DeviceId }
  | { type: 'dns'; device: DeviceId; query: DnsQuery }
  | { type: 'kyc'; fixtureId: KycFixtureId }
  | { type: 'dataset' }
  | { type: 'keyScope'; keyScope: KeyScope }
  | { type: 'erasure'; tenantId: TenantId }
  | { type: 'shred'; tenantId: TenantId }
  | { type: 'readTenants' }
  | { type: 'story'; ruleId: SigmaRuleId }
  | { type: 'tyler'; actionId: TylerActionId }
  | { type: 'actor'; actionId: ActorActionId };

export type SdsLocate = { pane: 'ops'; group: OpsGroupId; device?: DeviceId } | { pane: 'control-plane'; tab: SecTab };

export interface SdsStep extends GuidedStepBase {
  locate: SdsLocate;
  run: SdsRun;
  /** Text for steps whose answer is not an API verdict (policy changes and re-keying). */
  resultCode?: string;
  resultNote?: string;
  isDone: (state: SdsSessionState) => boolean;
}

export type SdsMission = GuidedMissionBase<SdsStep>;

const seat = (p: { name: string; role: string }) => ({ who: p.name, role: p.role });
const SAMIRA = seat(PERSONAS.samira);
const MEILING = seat(PERSONAS.meiling);
const DEVON = seat(PERSONAS.devon);
const TYLER = seat(PERSONAS.tyler);
const ACTOR = { who: PERSONAS.actor.name, role: 'Untrusted internet' };
const NETSEC = seat(SEC_PERSONAS.netsec);
const DPO = seat(SEC_PERSONAS.dpo);
const SOC = seat(SEC_PERSONAS.soc);

const SASE_TAB = 'Cloudflare One tab';
const VAULT_TAB = 'Cloud DLP & KMS Vault tab';
const SOC_TAB = 'Splunk ES & Tines tab';

export const SDS_MISSIONS: SdsMission[] = [
  {
    id: 'device-and-dns',
    name: 'Device and DNS',
    title: 'Let only managed laptops in, and stop shadow AI uploads',
    goal:
      'Samira works remotely. Turn on the device check and the DNS block, then show a personal laptop is refused and a managed laptop still works.',
    terms: [
      { term: 'SASE', meaning: 'security delivered from the cloud, between the user and the app' },
      { term: 'Sinkhole', meaning: 'a DNS answer that sends a blocked site nowhere' }
    ],
    lesson: 'The personal laptop is refused (403) and the shadow AI site goes nowhere. The managed laptop and GitHub still work.',
    quiet: 'the DLP vault, the key hierarchy and the SOC tab.',
    steps: [
      {
        id: 'sase-policies',
        label: 'Turn on the device posture check and the shadow AI DNS block',
        ...NETSEC,
        where: SASE_TAB,
        focusIds: ['policy:requireDevicePosture', 'policy:sinkholeShadowAi'],
        locate: { pane: 'control-plane', tab: 'cf1' },
        actionLabel: 'Enforce both controls',
        run: { type: 'policy', patch: { sase: { requireDevicePosture: true, sinkholeShadowAi: true } } },
        resultCode: 'ENFORCED',
        resultNote: 'Unmanaged devices are denied before they reach the app, and shadow AI domains resolve to the sinkhole.',
        isDone: (s) => s.policies.sase.requireDevicePosture && s.policies.sase.sinkholeShadowAi
      },
      {
        id: 'sase-byod',
        label: 'Open the private ERP from a personal laptop',
        ...SAMIRA,
        where: 'Samira tab, choose the personal laptop, "Open erp.fincore.internal"',
        focusIds: ['group:sase', 'device:byod', 'op:access'],
        locate: { pane: 'ops', group: 'sase', device: 'byod' },
        actionLabel: 'Open from personal laptop',
        run: { type: 'access', device: 'byod' },
        isDone: (s) => s.missionAudit.m1.byodDenied403
      },
      {
        id: 'sase-shadow',
        label: 'Upload the Q4 forecast to a free AI summarizer',
        ...SAMIRA,
        where: 'Samira tab, "Upload Q4 forecast to free AI summarizer"',
        focusIds: ['group:sase', 'op:dns:shadow-llm-upload.example'],
        locate: { pane: 'ops', group: 'sase', device: 'byod' },
        actionLabel: 'Upload to the AI site',
        run: { type: 'dns', device: 'byod', query: 'shadow-llm-upload.example' },
        isDone: (s) => s.missionAudit.m1.shadowAiSinkholed
      },
      {
        id: 'sase-managed',
        label: 'Open the private ERP from the managed MacBook',
        ...SAMIRA,
        where: 'Samira tab, choose the managed MacBook, "Open erp.fincore.internal"',
        focusIds: ['group:sase', 'device:managed-warp', 'op:access'],
        locate: { pane: 'ops', group: 'sase', device: 'managed-warp' },
        actionLabel: 'Open from managed MacBook',
        run: { type: 'access', device: 'managed-warp' },
        isDone: (s) => s.missionAudit.m1.managedAllowed200
      },
      {
        id: 'sase-github',
        label: 'Push code to GitHub',
        ...SAMIRA,
        where: 'Samira tab, "Push code to GitHub"',
        focusIds: ['group:sase', 'op:dns:api.github.com'],
        locate: { pane: 'ops', group: 'sase', device: 'managed-warp' },
        actionLabel: 'Push to GitHub',
        run: { type: 'dns', device: 'managed-warp', query: 'api.github.com' },
        isDone: (s) => s.missionAudit.m1.githubResolved
      }
    ]
  },
  {
    id: 'mask-pii',
    name: 'Mask PII',
    title: 'Keep secrets out and PII masked',
    goal:
      'A KYC form can carry a pasted AWS key, and analysts read raw customer data. Turn on Cloud DLP, show the key is blocked and a normal record is stored as tokens.',
    terms: [
      { term: 'DLP', meaning: 'data loss prevention: finds secrets and personal data in text' },
      { term: 'Tokenize', meaning: 'swap a value for a stable fake one, so analysis still works' }
    ],
    lesson: 'The pasted key is refused (403). A clean record is stored, and the analyst dataset holds tokens only.',
    quiet: 'the SASE controls, the key hierarchy and the SOC tab.',
    steps: [
      {
        id: 'dlp-policies',
        label: 'Turn on secret inspection and PII tokenization',
        ...DPO,
        where: VAULT_TAB,
        focusIds: ['policy:inspectSecrets', 'policy:deidentifyPii'],
        locate: { pane: 'control-plane', tab: 'vault' },
        actionLabel: 'Enforce both controls',
        run: { type: 'policy', patch: { data: { inspectSecrets: true, deidentifyPii: true } } },
        resultCode: 'ENFORCED',
        resultNote: 'Cloud DLP now inspects intake for credentials and tokenizes PII before analysts read it.',
        isDone: (s) => s.policies.data.inspectSecrets && s.policies.data.deidentifyPii
      },
      {
        id: 'dlp-key',
        label: 'Submit the KYC form that has an AWS key pasted in the notes',
        ...MEILING,
        where: 'Mei-Ling / Devon tab, "KYC with pasted AWS access key in notes"',
        focusIds: ['group:data', 'op:kyc:kyc_aws_key'],
        locate: { pane: 'ops', group: 'data' },
        actionLabel: 'Submit the form with the key',
        run: { type: 'kyc', fixtureId: 'kyc_aws_key' },
        isDone: (s) => s.missionAudit.m2.secretBlocked403
      },
      {
        id: 'dlp-clean',
        label: 'Submit a normal KYC record',
        ...MEILING,
        where: 'Mei-Ling / Devon tab, "Normal KYC onboarding"',
        focusIds: ['group:data', 'op:kyc:kyc_clean'],
        locate: { pane: 'ops', group: 'data' },
        actionLabel: 'Submit the normal record',
        run: { type: 'kyc', fixtureId: 'kyc_clean' },
        isDone: (s) => s.missionAudit.m2.cleanKycTokenized200
      },
      {
        id: 'dlp-bi',
        label: 'Load the BI dataset as the analyst',
        ...DEVON,
        where: 'Mei-Ling / Devon tab, "Load dataset"',
        focusIds: ['group:data', 'op:dataset'],
        locate: { pane: 'ops', group: 'data' },
        actionLabel: 'Load the dataset',
        run: { type: 'dataset' },
        isDone: (s) => s.missionAudit.m2.analystZeroRawPii
      }
    ]
  },
  {
    id: 'crypto-shred',
    name: 'Crypto-shred',
    title: 'Erase one customer without touching the others',
    goal:
      'A tenant asks for all its data to be erased. Give each tenant its own key, shred only that key, and show the other tenants still decrypt.',
    terms: [
      { term: 'KEK', meaning: 'key-encryption key: the key that protects the data keys' },
      { term: 'Crypto-shred', meaning: 'destroy the key so the data can never be read again' }
    ],
    lesson: 'Only the erased tenant returns 410. The other two tenants still return 200.',
    quiet: 'the SASE controls, DLP and the SOC tab.',
    steps: [
      {
        id: 'shred-rekey',
        label: 'Re-key the vault with one key per tenant',
        ...DPO,
        where: `${VAULT_TAB}, "Re-key: one KEK per tenant"`,
        focusIds: ['op:rekey-per-tenant'],
        locate: { pane: 'control-plane', tab: 'vault' },
        actionLabel: 'Re-key per tenant',
        run: { type: 'keyScope', keyScope: 'per-tenant-kek' },
        resultCode: 'VAULT_REKEYED',
        resultNote: 'Each tenant now has its own key under the Cloud KMS root key.',
        isDone: (s) => s.vault.keyScope === 'per-tenant-kek'
      },
      {
        id: 'shred-request',
        label: 'File an erasure request for tenant-apac-01',
        ...MEILING,
        where: 'Mei-Ling / Devon tab, "Request erasure · tenant-apac-01"',
        focusIds: ['group:data', 'op:erasure:tenant-apac-01'],
        locate: { pane: 'ops', group: 'data' },
        actionLabel: 'Request erasure',
        run: { type: 'erasure', tenantId: 'tenant-apac-01' },
        isDone: (s) => s.erasures.some((e) => e.tenantId === 'tenant-apac-01')
      },
      {
        id: 'shred-execute',
        label: 'Execute the crypto-shred as the DPO',
        ...DPO,
        where: `${VAULT_TAB}, erasure queue, "Execute crypto-shred"`,
        focusIds: ['op:shred:tenant-apac-01'],
        locate: { pane: 'control-plane', tab: 'vault' },
        actionLabel: 'Execute crypto-shred',
        run: { type: 'shred', tenantId: 'tenant-apac-01' },
        isDone: (s) => s.vault.tenants['tenant-apac-01'].status !== 'ENABLED'
      },
      {
        id: 'shred-read',
        label: 'Query every tenant’s ledger',
        ...DEVON,
        where: 'Mei-Ling / Devon tab, "Run query"',
        focusIds: ['group:data', 'op:read-tenants'],
        locate: { pane: 'ops', group: 'data' },
        actionLabel: 'Run the query',
        run: { type: 'readTenants' },
        isDone: (s) => s.missionAudit.m3.apacShredded410 && s.missionAudit.m3.siblingsStill200
      }
    ]
  },
  {
    id: 'detect-contain',
    name: 'Detect and contain',
    title: 'Detect a stolen account and contain it automatically',
    goal:
      'Tyler’s account is used from Lagos minutes after Tokyo. Turn on the detection, let the SOC run the Tines story, then show the attacker is cut off and Tyler is not.',
    terms: [
      { term: 'Sigma', meaning: 'a shared format for detection rules' },
      { term: 'SOAR', meaning: 'automated response: here a Tines story that ends the session and blocks the network' }
    ],
    lesson: 'Impossible travel raises a notable. The story revokes the attacker’s session and blocks their network. Tyler’s Tokyo session still works.',
    quiet: 'the SASE controls, DLP and the key vault.',
    steps: [
      {
        id: 'soc-rule',
        label: 'Turn on the Impossible Travel detection',
        ...SOC,
        where: `${SOC_TAB}, Correlation searches`,
        focusIds: ['policy:IMPOSSIBLE_TRAVEL'],
        locate: { pane: 'control-plane', tab: 'soc' },
        actionLabel: 'Enable the search',
        run: { type: 'policy', patch: { detection: { enabled: { IMPOSSIBLE_TRAVEL: true } } } },
        resultCode: 'ENFORCED',
        resultNote: 'The correlation search now runs on every sign-in event.',
        isDone: (s) => s.policies.detection.enabled.IMPOSSIBLE_TRAVEL
      },
      {
        id: 'soc-lagos',
        label: 'Sign in as Tyler from Lagos with the stolen password',
        ...ACTOR,
        where: 'Tyler / External Actor tab, "Sign in as Tyler from Lagos"',
        focusIds: ['group:auth', 'op:actor:impossible_travel'],
        locate: { pane: 'ops', group: 'auth' },
        actionLabel: 'Sign in from Lagos',
        run: { type: 'actor', actionId: 'impossible_travel' },
        isDone: (s) => s.missionAudit.m4.sigmaAlertFired
      },
      {
        id: 'soc-story',
        label: 'Run the Tines story on the notable',
        ...SOC,
        where: `${SOC_TAB}, Incident Review, "Run Tines story"`,
        focusIds: ['op:story'],
        locate: { pane: 'control-plane', tab: 'soc' },
        actionLabel: 'Run the Tines story',
        run: { type: 'story', ruleId: 'IMPOSSIBLE_TRAVEL' },
        isDone: (s) => s.missionAudit.m4.soarContained
      },
      {
        id: 'soc-retry',
        label: 'Try the treasury API with the hijacked session',
        ...ACTOR,
        where: 'Tyler / External Actor tab, "Call treasury API with hijacked session"',
        focusIds: ['group:auth', 'op:actor:attacker_api_call'],
        locate: { pane: 'ops', group: 'auth' },
        actionLabel: 'Call the treasury API',
        run: { type: 'actor', actionId: 'attacker_api_call' },
        isDone: (s) => s.events.some((e) => e.source === 'actor' && e.httpStatus >= 400)
      },
      {
        id: 'soc-tyler',
        label: 'Open the treasury dashboard as Tyler in Tokyo',
        ...TYLER,
        where: 'Tyler / External Actor tab, "Open treasury dashboard"',
        focusIds: ['group:auth', 'op:tyler:tokyo_dashboard'],
        locate: { pane: 'ops', group: 'auth' },
        actionLabel: 'Open the dashboard',
        run: { type: 'tyler', actionId: 'tokyo_dashboard' },
        isDone: (s) => s.missionAudit.m4.tokyoStill200
      }
    ]
  }
];
