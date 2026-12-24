import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkMail, discoverDmarc, evaluateDmarc } from '../src/checks/mail.mjs';
import { bulkSenderReadiness } from '../src/readiness.mjs';
import { finding } from '../src/finding.mjs';

const ids = (list) => list.map((x) => x.id);
const zone = (records) => async (name) => records[name] ?? [];
const REC = 'v=DMARC1; p=reject; rua=mailto:a@example.com';

// --- Organizational Domain (RFC 9989 section 4.10.2) ---

const DISCOVERY = [
  ['the record with the fewest labels wins, not the nearest one', 'a.b.example.com',
    { '_dmarc.b.example.com': [REC], '_dmarc.example.com': [REC] }, 'example.com'],
  ['the RFC example: records at mail.example.com and example.com', 'a.mail.example.com',
    { '_dmarc.mail.example.com': [REC], '_dmarc.example.com': [REC] }, 'example.com'],
  ['psd=n stops the walk and is the Organizational Domain', 'a.mail.example.com',
    { '_dmarc.mail.example.com': [`${REC}; psd=n`], '_dmarc.example.com': [REC] }, 'mail.example.com'],
  ['psd=y: the record one label below it is used', 'a.b.example.com',
    { '_dmarc.b.example.com': [REC], '_dmarc.example.com': [REC], '_dmarc.com': [`${REC}; psd=y`] }, 'example.com'],
  ['psd=y with nothing one label below: the PSD record applies', 'a.b.example.com',
    { '_dmarc.b.example.com': [REC], '_dmarc.com': [`${REC}; psd=Y`] }, 'com'],
  ['psd=y stops the walk on a multi-label suffix', 'shop.example.co.test',
    { '_dmarc.example.co.test': [REC], '_dmarc.co.test': [`${REC}; psd=y`], '_dmarc.test': [REC] }, 'example.co.test'],
  ['an unknown psd value is treated as unset', 'a.b.example.com',
    { '_dmarc.b.example.com': [`${REC}; psd=x`], '_dmarc.example.com': [REC] }, 'example.com'],
];
for (const [name, domain, records, expected] of DISCOVERY) {
  test(`discoverDmarc: ${name}`, async () => {
    const r = await discoverDmarc(domain, zone(records));
    assert.equal(r.name, expected);
    assert.equal(r.inherited, true);
    assert.deepEqual(r.records, records[`_dmarc.${expected}`]);
  });
}

// --- np tag (section 4.7) ---

const deps = (records, exists) => ({
  lookupTxt: zone(records), lookupMx: async () => [], lookupAddresses: async () => ({ a: [], aaaa: [] }),
  fetchPolicy: async () => ({}), domainExists: exists,
});
const NP = { '_dmarc.example.com': ['v=DMARC1; p=reject; sp=quarantine; np=none; rua=mailto:a@example.com'] };

test('np applies to a subdomain that does not exist, sp to one that does', async () => {
  const gone = await checkMail('gone.example.com', { deps: deps(NP, async () => false) });
  assert.ok(gone.some((f) => f.id === 'dmarc/policy-none' && /np=none/.test(f.title)));
  const real = await checkMail('real.example.com', { deps: deps(NP, async () => true) });
  assert.ok(real.some((f) => f.id === 'dmarc/policy-quarantine' && /sp=quarantine/.test(f.title)));
});

test('existence is looked up only when an inherited record has np', async () => {
  const boom = async () => { throw new Error('must not be called'); };
  const noNp = await checkMail('a.example.com', { deps: deps({ '_dmarc.example.com': [REC] }, boom) });
  assert.ok(ids(noNp).includes('dmarc/policy-reject'));
  const own = await checkMail('example.com', { deps: deps(NP, boom) });
  assert.ok(ids(own).includes('dmarc/policy-reject'));
});

test('np: when existence cannot be looked up the DMARC result is an error, not a guess', async () => {
  const r = await checkMail('a.example.com', { deps: deps(NP, async () => { throw Object.assign(new Error('x'), { code: 'ESERVFAIL' }); }) });
  assert.deepEqual(ids(r.filter((f) => f.check === 'dmarc')), ['dmarc/lookup-error']);
});

// --- invalid policy (section 4.10.1) ---

const ready = (record) => {
  const dmarc = evaluateDmarc([record]);
  const rest = [finding('spf', 'info', 'x', { id: 'spf/record' }), finding('dkim', 'pass', 'x', { id: 'dkim/key-ok' })];
  return { dmarc, verdict: bulkSenderReadiness([...rest, ...dmarc]).verdict };
};

test('an invalid policy without rua: receivers apply no DMARC, so NOT READY', () => {
  for (const rec of ['v=DMARC1; p=banana', 'v=DMARC1;', 'v=DMARC1; p=banana; rua=none', 'v=DMARC1; p=banana; rua=mailto:']) {
    const { dmarc, verdict } = ready(rec);
    assert.equal(verdict, 'NOT READY', rec);
    assert.ok(ids(dmarc).includes('dmarc/policy-invalid'));
    assert.ok(!ids(dmarc).includes('dmarc/policy-fallback-none'));
  }
});

test('an invalid policy with a valid rua acts as p=none under RFC 9989, so the answer is CANNOT TELL', () => {
  const { dmarc, verdict } = ready('v=DMARC1; p=banana; rua=mailto:a@example.com');
  assert.equal(verdict, 'CANNOT TELL');
  assert.ok(ids(dmarc).includes('dmarc/policy-invalid'));
  assert.ok(ids(dmarc).includes('dmarc/policy-fallback-none'));
});

test('an invalid sp or np cancels a valid p, so p=reject is not reported as a pass', () => {
  for (const tag of ['sp=banana', 'np=banana', 'sp=']) {
    const { dmarc, verdict } = ready(`${REC}; ${tag}`);
    assert.ok(!ids(dmarc).includes('dmarc/policy-reject'), tag);
    assert.match(dmarc.find((f) => f.id === 'dmarc/policy-invalid').title, new RegExp(tag));
    assert.equal(verdict, 'CANNOT TELL');
  }
});

test('a valid policy, in any letter case, stays READY', () => {
  assert.equal(ready('v=DMARC1; p=Reject; sp=NONE; np=Quarantine').verdict, 'READY');
});
