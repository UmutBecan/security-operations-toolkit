// Counts the DNS-querying terms an SPF evaluation can reach (RFC 7208 section 4.6.4): include, a, mx, ptr, exists
// and redirect=, followed through include: and redirect=. This is the worst case, a sender that matches nothing.
// It also counts void lookups (answers with no records). Every lookup is injected.

export const isSpfRecord = (r) => /^v=spf1(\s|$)/i.test(r.trim());

// Stop walking here. The limit is 10; going a little further gives a useful number, and the cap bounds the
// number of DNS queries a hostile record can cause (at most one per counted term).
const WALK_CAP = 30;

const normalize = (name) => name.toLowerCase().replace(/\.$/, '');

export async function walkSpf(domain, record, { lookupTxt, lookupMx, lookupAddresses }) {
  const walk = { count: 0, voids: 0, capped: false, problems: [], macros: [], unchecked: [], failed: [] };

  const visit = async (current, text, path) => {
    const terms = text.trim().split(/\s+/).slice(1);
    const allAt = terms.findIndex((t) => /^[+\-~?]?all$/i.test(t));
    // Nothing after "all" is evaluated, and redirect= is ignored when there is an "all" (sections 5.1, 6.1).
    const reachable = (allAt < 0 ? terms : terms.slice(0, allAt))
      .map((t) => t.replace(/^[+\-~?]/, ''))
      .filter((t) => /^(include|a|mx|ptr|exists)([:/]|$)/i.test(t));
    const redirect = allAt < 0 ? terms.find((t) => /^redirect=/i.test(t)) : undefined;
    if (redirect) reachable.push(redirect);

    for (const term of reachable) {
      if (walk.capped) return;
      walk.count += 1;
      if (walk.count > WALK_CAP) { walk.capped = true; return; }
      const name = term.match(/^[a-z]+/i)[0].toLowerCase();
      const follows = name === 'include' || name === 'redirect';
      if (name === 'ptr') continue;
      if (term.includes('%')) {
        // The target depends on the sender. For include and redirect that hides further terms.
        if (follows) walk.macros.push(term);
        else walk.unchecked.push(`${term} (macro)`);
        continue;
      }
      const value = name === 'redirect' ? term.slice('redirect='.length) : (term.match(/^[a-z]+:([^/]*)/i)?.[1] ?? '');
      const target = normalize(value || (follows ? '' : current));
      if (!target) { walk.problems.push(`"${term}" names no domain`); continue; }
      try {
        if (name === 'mx') {
          if ((await lookupMx(target)).length === 0) walk.voids += 1;
        } else if (name === 'a' || name === 'exists') {
          const { a, aaaa } = await lookupAddresses(target);
          if (a.length === 0 && (name === 'exists' || aaaa.length === 0)) walk.voids += 1;
        } else if (path.includes(target)) {
          walk.problems.push(`include loop: ${[...path, target].join(' -> ')}`);
        } else {
          const txt = await lookupTxt(target);
          if (txt.length === 0) walk.voids += 1;
          const found = txt.filter(isSpfRecord);
          if (found.length === 1) await visit(target, found[0], [...path, target]);
          else {
            walk.problems.push(`${target} has ${found.length === 0 ? 'no SPF record' : `${found.length} SPF records`} `
              + '(RFC 7208 makes this a permanent error for a receiver that reaches it)');
          }
        }
      } catch (err) {
        const message = `DNS lookup for ${target} failed (${err.code || err.message})`;
        if (follows) walk.problems.push(message);
        else { walk.unchecked.push(message); walk.failed.push(target); }
      }
    }
  };

  await visit(normalize(domain), record, [normalize(domain)]);
  walk.complete = !walk.capped && walk.problems.length === 0 && walk.macros.length === 0;
  return walk;
}
