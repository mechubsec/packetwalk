// Inline everything into one offline index.html with a hash-pinned Content-Security-Policy.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const SOURCES = ['apps.js', 'junos.js', 'walk.js', 'sample.js', 'ui.js'];
const read = (name) => readFileSync(new URL(name, import.meta.url), 'utf8');

/** Return the text of index.html built from src/. */
export function build() {
  const script = `\n${SOURCES.map((name) => read(`src/${name}`).replace(/^import .*\n/gm, '').replace(/^export /gm, '')).join('\n')}`;
  if (/<\/script|<!--/i.test(script)) throw new Error('the script contains text that would end or confuse the script element');
  const hash = createHash('sha256').update(script).digest('base64');
  const policy = `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`;
  const mark = `data:image/svg+xml;base64,${Buffer.from(read('mechub-mark.svg')).toString('base64')}`;
  // Function replacers: the inserted text must not be read as $-patterns.
  return read('src/page.html')
    .replace('__CSP__', () => policy)
    .replaceAll('__MARK__', () => mark)
    .replace('/*__SCRIPT__*/', () => script);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) writeFileSync(new URL('index.html', import.meta.url), build());
