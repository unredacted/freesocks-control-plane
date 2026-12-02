import { describe, expect, test } from 'vitest';
import {
  ATTENTION_ACTIONS,
  ATTENTION_KINDS,
  NAME_BLOCKS,
  CLIENT_CHECK_ENGINES,
  CLIENT_CHECK_SESSION_CODES,
  CLIENT_CHECK_UNCHECKED_CODES,
  CLIENT_CHECK_VERDICTS,
  DELIVERY_NOTICE_CODES,
  DELIVERY_UNAVAILABLE_CODES,
  INBOUND_UNSUPPORTED_CODES,
  L7_CERTIFICATE_CODES,
  LAYER_EXCLUSION_CODES,
  POOL_CODES,
  PREFLIGHT_BLOCKER_CODES,
  PREFLIGHT_WARNING_CODES,
  SETUP_ACCOUNT_REASONS,
  SETUP_BLOCKER_CODES,
  SETUP_RUN_NEEDS,
  SETUP_RUN_STAGES,
  SETUP_STEP_IDS,
  SETUP_STEP_STATUSES,
  SETTINGS_WARNING_CODES,
  WORKFLOW_CODES,
  VERIFICATION_STALE_REASONS,
} from '../../shared/contracts/edgeCodes';
import {
  ATTENTION_ACTION_LABELS,
  CLIENT_CHECK_COPY,
  CLIENT_CHECK_ENGINE_LABELS,
  EDGE_CODE_COPY,
  EDGE_HEALTH_LABELS,
  OUTSIDE_REACH_LABELS,
  outsideReachOf,
  outsideReachTone,
  EDGE_REFUSAL_COPY,
  EDGE_STATUS_LABELS,
  INBOUND_UNSUPPORTED_COPY,
  inboundUnsupportedCopy,
  ROTATION_PHASE_LABELS,
  SETUP_ACCOUNT_REASON_COPY,
  SETUP_RUN_NEED_COPY,
  SETUP_RUN_PLAIN_STAGES,
  SETUP_RUN_STAGE_STEP,
  setupRunNeedCopy,
  SETUP_STATUS_LABELS,
  SETUP_STEP_TITLES,
  auditActionLabel,
  codeExplain,
  codeFix,
  codeLabel,
  edgeStatusLabel,
  failedRunLabel,
  humanizeCode,
  phaseLabel,
  PLAIN_ATTENTION_ACTION_LABELS,
  PLAIN_WORDS,
  plainAuditActionLabel,
  plainWords,
  providerAnswerWords,
  RESTORE_PHASE_WORDS,
  restorePhaseWords,
  SKIP_DIRECT,
  skipDirectHeldWords,
  skipDirectOffered,
} from './edgeCodes';

const EVERY_CODE = [
  ...SETUP_BLOCKER_CODES,
  ...PREFLIGHT_BLOCKER_CODES,
  ...PREFLIGHT_WARNING_CODES,
  ...ATTENTION_KINDS,
  ...LAYER_EXCLUSION_CODES,
  ...DELIVERY_UNAVAILABLE_CODES,
  ...DELIVERY_NOTICE_CODES,
  ...POOL_CODES,
  ...WORKFLOW_CODES,
  ...VERIFICATION_STALE_REASONS,
  ...SETTINGS_WARNING_CODES,
  ...L7_CERTIFICATE_CODES,
  ...NAME_BLOCKS,
];

const EM_DASH = '—';

describe('EDGE_CODE_COPY', () => {
  test('every tuple literal has a label and an explanation', () => {
    const missing = EVERY_CODE.filter((c) => {
      const e = EDGE_CODE_COPY[c];
      return !e || !e.label.trim() || !e.explain.trim();
    });
    expect(missing).toEqual([]);
  });

  test('no copy contains an em-dash or an API path', () => {
    const offenders: string[] = [];
    for (const [code, e] of Object.entries(EDGE_CODE_COPY)) {
      for (const text of [e.label, e.explain, e.fix ?? '']) {
        if (text.includes(EM_DASH) || text.includes('/api/')) offenders.push(`${code}: ${text}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  test('labels are short and explanations are sentences', () => {
    for (const e of Object.values(EDGE_CODE_COPY)) {
      expect(e.label.split(/\s+/).length).toBeLessThanOrEqual(6);
      expect(e.explain.trim().endsWith('.')).toBe(true);
      if (e.fix) expect(e.fix.trim().endsWith('.')).toBe(true);
    }
  });
});

describe('a WebSocket node and load balancers', () => {
  test('the refusal and the plan reason say why and point at a CDN, in plain sentences', () => {
    expect(codeExplain('l4_not_for_websocket')).toContain(
      'A load balancer cannot front a WebSocket node',
    );
    expect(codeFix('l4_not_for_websocket')).toBe('Use a CDN.');
    expect(SETUP_ACCOUNT_REASON_COPY.l4_not_for_websocket.explain).toContain('WebSocket node');
    expect(SETUP_ACCOUNT_REASON_COPY.l4_not_for_websocket.fix).toBe('Use a CDN account.');
  });

  test('"No backup elsewhere": a second CDN for a WebSocket node, another load balancer elsewhere', () => {
    // The attention row shows the kind's words, then the reason's label and fix.
    expect(codeExplain('reduced_resilience')).toContain('no backup at another provider');
    expect(codeLabel('second_cdn_needed')).toBe('Needs a second CDN');
    expect(codeFix('second_cdn_needed')).toContain('second CDN account');
    expect(codeFix('second_cdn_needed')).toContain('other than the one in use');
    // Not every transport only a CDN can front is a WebSocket node's (a plaintext origin's too).
    expect(codeExplain('second_cdn_needed')).toContain('Only a CDN can front these transports');
    expect(codeExplain('second_cdn_needed')).not.toContain('WebSocket');
    expect(codeFix('one_group')).toContain("another provider's load balancer works");
    for (const code of ['one_group', 'second_cdn_needed', 'l4_not_for_websocket'])
      for (const text of [codeLabel(code), codeExplain(code), codeFix(code) ?? ''])
        expect(text.includes(EM_DASH) || text.includes('/api/')).toBe(false);
  });
});

describe('EDGE_REFUSAL_COPY', () => {
  const REFUSALS = [
    'host_adopt_required',
    'host_adopt_mismatch',
    'listener_in_use',
    'needs_rotation',
    'origin_address_locked',
    'match_rule_overlap',
    'node_already_bound',
    'server_already_bound',
    'throttled',
    'restore_in_progress',
    'restore_not_running',
    'restore_not_held_at_direct',
    'plan_changed',
    'consent_withdrawn_hidden',
    'account_switch_late',
    'test_link_no_match',
    'test_link_render_failed',
    'use_manual_setup',
    'choose_mode',
    'test_account_used_up',
    'credential_unresolved',
    'node_unknown',
    'node_address_unknown',
    'keep_direct_enrolled',
    'reprotect_not_bound',
    'reprotect_not_enrolled',
    'reprotect_mixed_accounts',
    'reprotect_no_room',
    'no_location',
    'location_capacity',
    'location_not_offered',
    'location_unchecked',
    'location_options_needed',
    'location_in_use',
    'placement_on_location',
    'template_value_required',
    'pick_switch_late',
    'set_uncovered_listener',
    'set_too_large',
    'set_would_uncover',
    'location_unusable',
    'dns_account_unusable',
    'hostname_not_in_zone',
    'replacement_cannot_start',
  ];

  test('every refusal the pages meet is worded, and is part of the shared table', () => {
    for (const code of REFUSALS) {
      expect(EDGE_REFUSAL_COPY[code]?.label.trim()).toBeTruthy();
      expect(EDGE_REFUSAL_COPY[code]?.explain.trim()).toBeTruthy();
      expect(EDGE_CODE_COPY[code]).toBe(EDGE_REFUSAL_COPY[code]);
    }
    expect(codeLabel('needs_rotation')).toBe('Needs a rotation');
    expect(codeFix('host_adopt_required')).toContain('Adopt a Host');
    // Only a refusal whose server message names the reason lets it replace the fix.
    const fromServer = Object.entries(EDGE_REFUSAL_COPY)
      .filter(([, e]) => e.reasonFromServer)
      .map(([code]) => code);
    expect(fromServer.sort()).toEqual([
      'dns_account_unusable',
      'location_unusable',
      'replacement_cannot_start',
    ]);
    for (const code of fromServer) expect(codeFix(code)).toBeTruthy();
  });

  test('no refusal copy contains an em-dash or an API path, and every part is a sentence', () => {
    const offenders: string[] = [];
    for (const [code, e] of Object.entries(EDGE_REFUSAL_COPY)) {
      for (const text of [e.label, e.explain, e.fix ?? '']) {
        if (text.includes(EM_DASH) || text.includes('/api/')) offenders.push(`${code}: ${text}`);
      }
      expect(e.explain.trim().endsWith('.')).toBe(true);
      if (e.fix) expect(e.fix.trim().endsWith('.')).toBe(true);
    }
    expect(offenders).toEqual([]);
  });
});

describe('INBOUND_UNSUPPORTED_COPY', () => {
  test('every reason is worded, in sentences, without an em-dash or an API path', () => {
    const offenders: string[] = [];
    for (const code of INBOUND_UNSUPPORTED_CODES) {
      const e = INBOUND_UNSUPPORTED_COPY[code];
      expect(e.label.trim()).toBeTruthy();
      expect(e.label.split(/\s+/).length).toBeLessThanOrEqual(6);
      expect(e.explain.trim().endsWith('.')).toBe(true);
      if (e.fix) expect(e.fix.trim().endsWith('.')).toBe(true);
      for (const text of [e.label, e.explain, e.fix ?? '']) {
        if (text.includes(EM_DASH) || text.includes('/api/')) offenders.push(`${code}: ${text}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  test('an unknown reason is humanised, never returned bare', () => {
    expect(inboundUnsupportedCopy('protocol').label).toBe('Protocol not supported');
    expect(inboundUnsupportedCopy('brand_new_reason').label).toBe('Brand new reason');
    expect(inboundUnsupportedCopy('brand_new_reason').explain.endsWith('.')).toBe(true);
  });
});

describe('CLIENT_CHECK_COPY', () => {
  test('every verdict, session code and reason is worded, without an em-dash or an API path', () => {
    const offenders: string[] = [];
    for (const code of [
      ...CLIENT_CHECK_VERDICTS,
      ...CLIENT_CHECK_SESSION_CODES,
      ...CLIENT_CHECK_UNCHECKED_CODES,
    ]) {
      const e = CLIENT_CHECK_COPY[code];
      expect(e.label.trim()).toBeTruthy();
      expect(e.explain.trim().endsWith('.')).toBe(true);
      if (e.fix) expect(e.fix.trim().endsWith('.')).toBe(true);
      for (const text of [e.label, e.explain, e.fix ?? '']) {
        if (text.includes(EM_DASH) || text.includes('/api/')) offenders.push(`${code}: ${text}`);
      }
    }
    expect(offenders).toEqual([]);
    for (const engine of CLIENT_CHECK_ENGINES)
      expect(CLIENT_CHECK_ENGINE_LABELS[engine]).toBeTruthy();
  });
});

describe('guided setup run vocabularies', () => {
  test('every stage, state, need and account reason is worded, in sentences, without an em-dash or an API path', () => {
    // One table: every stage maps to a plain step (`publish` is "Going live").
    for (const s of SETUP_RUN_STAGES) {
      const step = SETUP_RUN_STAGE_STEP[s];
      expect(step === 5 || !!SETUP_RUN_PLAIN_STAGES[step - 1]).toBe(true);
    }
    expect(SETUP_RUN_PLAIN_STAGES[SETUP_RUN_STAGE_STEP.publish - 1]).toBe('Going live');
    const offenders: string[] = [];
    const check = (code: string, e: { label: string; explain: string; fix?: string }) => {
      expect(e.label.trim()).toBeTruthy();
      expect(e.label.split(/\s+/).length).toBeLessThanOrEqual(6);
      expect(e.explain.trim().endsWith('.')).toBe(true);
      if (e.fix) expect(e.fix.trim().endsWith('.')).toBe(true);
      for (const text of [e.label, e.explain, e.fix ?? '']) {
        if (text.includes(EM_DASH) || text.includes('/api/')) offenders.push(`${code}: ${text}`);
      }
    };
    for (const code of SETUP_RUN_NEEDS) check(code, SETUP_RUN_NEED_COPY[code]);
    for (const code of SETUP_ACCOUNT_REASONS) check(code, SETUP_ACCOUNT_REASON_COPY[code]);
    expect(offenders).toEqual([]);
    // A CDN location is a DNS zone: the words name the location, never account settings.
    for (const e of [
      SETUP_ACCOUNT_REASON_COPY.dns_zone_missing,
      EDGE_CODE_COPY.dns_zone_missing!,
    ]) {
      expect(e.explain).toBe('This location names no DNS zone.');
      expect(e.fix).toBe('Add a location in one of the zones the account reaches.');
    }
  });

  test('every need has exactly one button and an unknown need is humanised', () => {
    for (const code of SETUP_RUN_NEEDS) expect(SETUP_RUN_NEED_COPY[code].fix).toBeTruthy();
    expect(setupRunNeedCopy('try_it').label).toBe('Try each address');
    // A test account that could not be reset says so, in the run card's words.
    expect(setupRunNeedCopy('test_account_used_up').explain).toMatch(
      /^The test account is used up and could not be reset/,
    );
    expect(setupRunNeedCopy('node_not_approved').label).toBe('Approve go-live');
    expect(codeLabel('publish_held')).toBe('Waiting for go-live approval');
    expect(setupRunNeedCopy('brand_new_need').label).toBe('Brand new need');
    expect(setupRunNeedCopy(null).explain.endsWith('.')).toBe(true);
    for (const a of [
      'edge.setup_run.started',
      'edge.setup_run.go_live',
      'edge.render.enabled_by_setup',
    ])
      expect(auditActionLabel(a)).not.toMatch(/setup run|enabled by setup/i);
  });
});

describe('code helpers', () => {
  test('the CDN zone and DNS account answers are worded', () => {
    for (const code of [
      'location_check_failed',
      'dns_account_disabled',
      'no_zones',
      'zone_name_mismatch',
      'tls_configuration_missing',
      'zone_unreadable',
    ]) {
      expect(EDGE_CODE_COPY[code]?.label.trim()).toBeTruthy();
      expect(codeExplain(code)).not.toMatch(/^The server reported/);
    }
  });

  test('known codes resolve through the table', () => {
    expect(codeLabel('pool_empty')).toBe('Pool empty');
    expect(codeExplain('pool_empty')).toMatch(/published/);
    expect(codeFix('pool_empty')).toBe('Publish an edge.');
    expect(codeFix('not_found')).toBeUndefined();
    // A rejected token says which token kinds FCP accepts, per provider, not a bare "1000".
    expect(codeLabel('token_rejected')).toBe('Token rejected');
    expect(codeExplain('token_rejected')).toMatch(/^The provider rejected this token/);
    expect(codeFix('token_rejected')).toMatch(/Cloudflare takes user and account API tokens/);
    expect(codeFix('token_rejected')).toMatch(/Gandi takes personal access tokens only/);
  });

  test('unknown codes are humanised, never returned bare', () => {
    expect(codeLabel('some_new_server_code')).toBe('Some new server code');
    expect(codeLabel('edge.needs_rotation')).toBe('Edge needs rotation');
    expect(codeExplain('some_new_server_code')).toBe('The server reported Some new server code.');
    expect(codeFix('some_new_server_code')).toBeUndefined();
    // A provider's own number (or an HTTP status) is named as one, never shown bare.
    expect(codeLabel('1000')).toBe('Provider error 1000');
    expect(codeExplain('9109')).toMatch(/its own error code 9109/);
    expect(codeLabel(null)).toBe('');
    expect(codeLabel(undefined)).toBe('');
  });

  test('humanizeCode keeps the acronyms operators read', () => {
    expect(humanizeCode('l7_auto_select_blocked')).toBe('L7 auto select blocked');
    expect(humanizeCode('dns_zone_missing')).toBe('DNS zone missing');
    expect(humanizeCode('origin-tls-mismatch')).toBe('Origin TLS mismatch');
    expect(humanizeCode('')).toBe('');
  });
});

describe('phase, status and step maps', () => {
  test('every documented rotation phase has a label and a terminal verdict', () => {
    const phases = [
      'select',
      'provisioning',
      'verifying',
      'publishing',
      'host_flipping',
      'confirming',
      'finalizing',
      'rolling_back',
      'done',
      'failed',
      'rolled_back',
      'quarantined',
      'cancelled',
    ];
    for (const p of phases) expect(ROTATION_PHASE_LABELS[p]).toBeTruthy();
    expect(phaseLabel('host_flipping')).toBe('Flipping Hosts');
    expect(phaseLabel('brand_new_phase')).toBe('Brand new phase');
  });

  test('every live edge status has a label', () => {
    const statuses = [
      'planning',
      'provisioning',
      'verifying',
      'active',
      'draining',
      'destroying',
      'destroyed',
      'failed',
      'cancelled',
      'quarantined',
      'needs_operator',
    ];
    for (const s of statuses) expect(EDGE_STATUS_LABELS[s]).toBeTruthy();
    expect(edgeStatusLabel('needs_operator')).toBe('Needs operator');
  });

  test('setup steps, statuses and attention actions are fully labelled', () => {
    for (const id of SETUP_STEP_IDS) expect(SETUP_STEP_TITLES[id]).toBeTruthy();
    for (const s of SETUP_STEP_STATUSES) expect(SETUP_STATUS_LABELS[s]).toBeTruthy();
    for (const a of ATTENTION_ACTIONS) expect(ATTENTION_ACTION_LABELS[a]).toBeTruthy();
  });

  test("health is the provider's own check; reachability from outside has words of its own", () => {
    // A load balancer whose backend check passes can still reset every connection.
    for (const label of Object.values(EDGE_HEALTH_LABELS)) {
      expect(label).toMatch(/provider/i);
      expect(label).not.toMatch(/online/i);
      expect(label).not.toContain(EM_DASH);
    }
    for (const label of Object.values(OUTSIDE_REACH_LABELS)) expect(label).not.toContain(EM_DASH);
    const at = (...verdicts: string[]) => ({
      byCountry: verdicts.map((verdict, i) => ({ country: `C${i}`, verdict })),
    });
    expect(outsideReachOf(null)).toBe('unchecked');
    expect(outsideReachOf(at())).toBe('unchecked');
    expect(outsideReachOf(at('unknown'))).toBe('unchecked');
    expect(outsideReachOf(at('reachable', 'reachable', 'unknown'))).toBe('reachable');
    expect(outsideReachOf(at('unreachable', 'unreachable'))).toBe('unreachable');
    expect(outsideReachOf(at('reachable', 'unreachable'))).toBe('partly');
    expect(outsideReachOf(at('mixed'))).toBe('partly');
    expect(outsideReachTone('unreachable')).toBe('danger');
    expect(outsideReachTone('unchecked')).toBe('muted');
  });

  test('audit actions map to words with a fallback', () => {
    expect(auditActionLabel('edge.published')).toBe('Edge published');
    expect(auditActionLabel('admin.edge.something_odd')).toBe('Edge something odd');
    expect(auditActionLabel('probe.new_thing')).toBe('Probe new thing');
  });

  test('a failed run is named by what it was: a spare is no replacement', () => {
    const spare = { kind: 'provision', spare: true };
    expect(plainAuditActionLabel('edge.rotation_failed', spare)).toBe('Adding a spare failed');
    expect(plainAuditActionLabel('edge.rotation_failed', { kind: 'provision', spare: false })).toBe(
      'Adding an address failed',
    );
    expect(plainAuditActionLabel('edge.rotation_failed', { kind: 'publish' })).toBe(
      'Putting an address in use failed',
    );
    // A replacement, or a row from before the kind was recorded, stays a replacement.
    expect(plainAuditActionLabel('edge.rotation_failed', { kind: 'replace' })).toBe(
      'Replacement failed',
    );
    expect(plainAuditActionLabel('edge.rotation_failed')).toBe('Replacement failed');
    expect(auditActionLabel('edge.rotation_failed', spare)).toBe('Standby provision failed');
    expect(auditActionLabel('edge.rotation_failed', { kind: 'replace' })).toBe('Rotation failed');
    expect(failedRunLabel(spare, true)?.explain).toBe(
      'A new spare address for this fronted node could not be created.',
    );
    for (const plain of [true, false])
      for (const f of [spare, { kind: 'provision', spare: false }, { kind: 'publish' }]) {
        const w = failedRunLabel(f, plain)!;
        expect(`${w.label} ${w.explain}`).not.toMatch(/—|_|replace/i);
      }
  });

  test("the provider's answer as a sentence, or nothing", () => {
    expect(providerAnswerWords({ answer: '1 input is not valid' })).toBe(
      'The provider answered: 1 input is not valid.',
    );
    expect(providerAnswerWords({ answer: 'Quota exceeded.' })).toBe(
      'The provider answered: Quota exceeded.',
    );
    expect(providerAnswerWords({ answer: ' ' })).toBeNull();
    expect(providerAnswerWords({})).toBeNull();
    expect(providerAnswerWords(null)).toBeNull();
  });
});

describe('plain words (the simple screens)', () => {
  test('the table maps the technical terms the plan names, without an em-dash or an API path', () => {
    expect(PLAIN_WORDS.origin).toBe('fronted node');
    expect(PLAIN_WORDS.edge).toBe('address');
    expect(PLAIN_WORDS.published).toBe('in use');
    expect(PLAIN_WORDS.standby).toBe('spare');
    expect(PLAIN_WORDS.draining).toBe('retiring');
    expect(PLAIN_WORDS.qualified).toBe('trusted');
    expect(PLAIN_WORDS.quarantine).toBe('paused for safety');
    expect(PLAIN_WORDS['host flip']).toBe('update the backend');
    // Singular and plural say the same thing.
    for (const [one, many] of [
      ['origin', 'origins'],
      ['edge', 'edges'],
      ['standby', 'standbys'],
      ['listener', 'listeners'],
      ['inbound', 'inbounds'],
      ['endpoint', 'endpoints'],
      ['rotation', 'rotations'],
    ] as const) {
      expect(PLAIN_WORDS[many]!.startsWith(PLAIN_WORDS[one]!.split(' ')[0]!)).toBe(true);
    }
    expect(plainWords('Run Qualify front on the edge.')).toBe('Check the address.');
    expect(plainWords('Thaw when the maintenance is over.')).toBe(
      'Resume new work when the maintenance is over.',
    );
    expect(plainWords('Publish an edge.')).toBe('Put an address in use.');
    expect(plainAuditActionLabel('admin.edge.test_provision')).toBe('Test address requested');
    for (const label of Object.values(PLAIN_ATTENTION_ACTION_LABELS)) {
      expect(label).not.toMatch(/\b(Thaw|Qualify|Publish|Provision|edge|origin)\b/);
    }
    for (const text of [
      ...Object.values(PLAIN_WORDS),
      ...Object.values(RESTORE_PHASE_WORDS),
      ...['relay.create', 'edge.published', 'edge.verified', 'edge.setup_run.go_live'].map(
        plainAuditActionLabel,
      ),
    ]) {
      expect(text).not.toContain(EM_DASH);
      expect(text).not.toContain('/api/');
    }
  });
  test('reads as English where a plain phrase lands next to an article or a noun', () => {
    expect(plainWords('The detector suspects a censor is blocking a published edge.')).toBe(
      'The detector suspects a censor is blocking an address in use.',
    );
    expect(plainWords('Published edge')).toBe('Address in use');
    expect(plainWords('Every published edge is the template edge.')).toBe(
      'Every address in use is the template address.',
    );
    expect(plainWords('An origin can carry it.')).toBe('A fronted node can carry it.');
    expect(plainWords('A rotation is in progress.')).toBe('An address replacement is in progress.');
    expect(plainWords('Rotate the credentials.')).toBe('Replace the credentials.');
    expect(plainWords('Nothing can provision an edge.')).toBe('Nothing can create an address.');
    // Every worded code, as the simple screens show it (attention rows included).
    const broken =
      /\b(an? in use|an? paused for safety|(in use|paused for safety) (CDN front|front|fronted node|address|spare|transport|slot)|an (fronted|spare|retiring|replace|create|trusted|trust|paused|transport|resume|check)\b|a (address|addresses)\b|(replace|create) address (the|this|an?|its)\b|transport of this transport)/i;
    const offenders: string[] = [];
    for (const table of [EDGE_CODE_COPY, SETUP_ACCOUNT_REASON_COPY, SETUP_RUN_NEED_COPY] as Array<
      Record<string, { label: string; explain: string; fix?: string }>
    >)
      for (const [code, c] of Object.entries(table))
        for (const text of [c.label, c.explain, c.fix ?? ''])
          if (broken.test(plainWords(text))) offenders.push(`${code}: ${plainWords(text)}`);
    expect(offenders).toEqual([]);
  });
  test('rewrites whole words only, keeping the leading capital', () => {
    expect(plainWords('Origin quarantined')).toBe('Fronted node paused for safety');
    expect(plainWords('Edge published')).toBe('Address in use');
    expect(plainWords('Standby edge, ready to publish')).toBe('Spare address, ready to publish');
    expect(plainWords('relayed')).toBe('relayed');
    expect(plainAuditActionLabel('edge.template.create')).toBe('Template created');
    expect(plainAuditActionLabel('edge.destroy_failed')).toBe('Address destroy failed');
    expect(restorePhaseWords('release_binding')).toBe('Handing members the direct address');
    expect(restorePhaseWords('brand_new')).toBe('Brand new');
  });
});

describe('"Skip restoring direct"', () => {
  const held = { purpose: 'delete_relay', phase: 'verify_direct', attempt: 2 };
  test('offered only for a removal held at the direct check', () => {
    expect(skipDirectOffered(held)).toBe(true);
    expect(skipDirectOffered(null)).toBe(false);
    expect(skipDirectOffered(undefined)).toBe(false);
    // The check has not run yet.
    expect(skipDirectOffered({ ...held, attempt: 0 })).toBe(false);
    // Every other step.
    for (const phase of [
      'freeze',
      'settle',
      'verify_fcp_raw',
      'release_binding',
      'restore',
      'finish',
    ])
      expect(skipDirectOffered({ ...held, phase })).toBe(false);
    // A restore that keeps the node.
    expect(skipDirectOffered({ ...held, purpose: 'release_requirement' })).toBe(false);
    expect(skipDirectOffered({ ...held, purpose: 'cancel_setup' })).toBe(false);
  });

  test('the confirm says members keep no direct entry; the note says why it holds; plain copy', () => {
    expect(SKIP_DIRECT.button).toBe('Skip restoring direct');
    expect(SKIP_DIRECT.body).toContain('Members on this node then keep no direct entry');
    expect(skipDirectHeldWords('no_direct_entry:group-1')).toContain(
      'no direct address, so this check cannot pass',
    );
    expect(skipDirectHeldWords('fetch_failed:group-1')).toContain('could not be read');
    expect(skipDirectHeldWords('unreadable_body:group-1')).toContain('could not be read');
    expect(skipDirectHeldWords('brand_new:group-1')).toMatch(/^Held: Brand new\. /);
    expect(skipDirectHeldWords(null)).toMatch(/^Held: the check did not pass\. /);
    const texts = [
      ...Object.values(SKIP_DIRECT),
      ...['no_direct_entry:g', 'fetch_failed:g', 'x:g', null].map(skipDirectHeldWords),
      codeLabel('restore_not_held_at_direct'),
      codeExplain('restore_not_held_at_direct'),
      codeFix('restore_not_held_at_direct') ?? '',
      codeLabel('restore_not_running'),
      codeExplain('restore_not_running'),
    ];
    for (const text of texts) {
      expect(text.includes(EM_DASH), text).toBe(false);
      expect(text.includes('/api/'), text).toBe(false);
      // The group key after the code never reaches the page.
      expect(text.includes('group-1'), text).toBe(false);
    }
    expect(plainAuditActionLabel('edge.restore.direct_skipped')).toBe(
      'Removal finished without restoring direct',
    );
    expect(plainAuditActionLabel('edge.relay.restore_finished')).toBe(
      'Direct address steps finished',
    );
    expect(auditActionLabel('edge.restore.direct_skipped')).toBe(
      'Direct check skipped to finish the delete',
    );
  });
});
