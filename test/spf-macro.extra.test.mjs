// A macro in include: or redirect= hides the lookup total. Neither readiness nor the verdict may call that OK.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkMail } from '../src/checks/mail.mjs';
import { bulkSenderReadiness } from '../src/readiness.mjs';
import { formatText, formatBatchText } from '../src/report.mjs';
import { finding } from '../src/finding.mjs';

const deps = {
  lookupTxt: async () => [], lookupMx: async () => [], lookupAddresses: async () => ({ a: [], aaaa: [] }), fetchPolicy: async () => ({}),
};
const spfOnly = async (record) => {
  const all = await checkMail('example.com', { deps: { ...deps, lookupTxt: async (n) => (n === 'example.com' ? [record] : []) } });
  return all.filter((f) => f.check === 'spf');
};

for (const record of ['v=spf1 include:%{d}._spf.x.test -all', 'v=spf1 redirect=%{d}.x.test']) {
  test(`macro is "cannot tell" in readiness and in the verdict: ${record}`, async () => {
    const findings = await spfOnly(record);
    assert.ok(findings.some((f) => f.id === 'spf/lookup-macro'));
    assert.equal(bulkSenderReadiness(findings).items[0].ok, null);
    assert.equal(formatText('example.com', findings).split('\n')[1],
      'Verdict: CANNOT TELL. SPF lookup total cannot be told (macro). No failures or warnings in the checks that ran.');
  });
}

test('batch verdict names the domains whose SPF lookup total cannot be told', () => {
  const macro = finding('spf', 'info', 't', { id: 'spf/lookup-macro' });
  const text = formatBatchText([{ domain: 'a.example', findings: [] }, { domain: 'b.example', findings: [macro] }]);
  assert.equal(text.split('\n')[0],
    'Verdict: CANNOT TELL. 2 domains. SPF lookup total cannot be told for b.example (macro). No failures or warnings in the checks that ran.');
});
