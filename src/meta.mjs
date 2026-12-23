import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

export const NAME = pkg.name;
export const VERSION = pkg.version;
// "git+https://github.com/<owner>/<repo>.git" -> "https://github.com/<owner>/<repo>"
export const REPO_URL = String(pkg.repository?.url || '').replace(/^git\+/, '').replace(/\.git$/, '');
// What a reader can really type: the package is not on npm, so `secops` exists only after a manual install.
export const RUN_COMMAND = `npx ${REPO_URL.replace('https://github.com/', 'github:')}`;
