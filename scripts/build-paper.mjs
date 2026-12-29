// Builds public/paper.html from docs/paper.md, inside the same page frame as the specification, so the report on the site is always
// the one in the repository.  node scripts/build-paper.mjs   (--check fails when the page is stale)
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const src = readFileSync(join(root, 'docs/paper.md'), 'utf8').replace(/\r/g, '');
const frame = readFileSync(join(root, 'public/spec.html'), 'utf8');

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const inline = (s) => {
  const code = [];
  let t = s.replace(/`([^`]+)`/g, (_, c) => { code.push(`<code>${esc(c)}</code>`); return `\u0000${code.length - 1}\u0000`; });
  t = esc(t)
    .replace(/https?:\/\/[^\s<]+?(?=[.,;]?(\s|$|\)))/g, (u) => `<a href="${u}">${u}</a>`)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>');
  return t.replace(/\u0000(\d+)\u0000/g, (_, i) => code[Number(i)]);
};

const title = src.match(/^# (.*)$/m)[1];
const authors = src.match(/^\*\*Authors:\*\* (.*)$/m)[1];
const affiliation = src.match(/^\*\*Affiliation:\*\* (.*)$/m)[1];
const status = src.match(/^\*([^*].*)\*$/m)[1];
const body = src.replace(/^# .*$/m, '').replace(/^\*\*Authors:\*\*.*$/m, '').replace(/^\*\*Affiliation:\*\*.*$/m, '').replace(/^\*[^*].*\*$/m, '');

const html = body.split(/\n{2,}/).map((block) => {
  const b = block.trim();
  if (!b) return '';
  const h = b.match(/^(#{2,4}) (.*)$/);
  if (h) { const n = h[1].length; return `<h${n}>${inline(h[2])}</h${n}>`; }
  const lines = b.split('\n');
  if (lines.every((l) => /^- /.test(l))) return `<ul>${lines.map((l) => `<li>${inline(l.slice(2))}</li>`).join('')}</ul>`;
  if (lines.every((l) => /^\d+\. /.test(l))) return `<ol>${lines.map((l) => `<li>${inline(l.replace(/^\d+\. /, ''))}</li>`).join('')}</ol>`;
  return `<p>${inline(lines.join(' '))}</p>`;
}).filter(Boolean).join('\n');

const description = 'The technical report on Seal: the format, the transparency log and its anchors, the post quantum plan, the threat model and the limits.';
const long = title.length > 60 ? ' class="long"' : '';
const hero = `<section class="wrap hero-in" aria-label="Page title"><div class="bento hero"><div class="tile say paper"><h1${long}>${esc(title)}</h1><p class="lede">${esc(authors)}. ${esc(affiliation)}.</p></div><div class="tile show pink"><px-icon name="book" class="art"></px-icon></div></div></section>`;
const main = `<main class="doc wrap light" id="main">\n<p><em>${inline(status)}</em></p>\n<p>The same report is on <a href="https://research.extrafemi.com/read/seal">Extrafemi Research</a>.</p>\n${html}\n</main>`;

let page = frame
  .replace(/<title>[^<]*<\/title>/, '<title>Technical report | Seal</title>')
  .replace(/<meta name="description" content="[^"]*">/, `<meta name="description" content="${description}">`)
  .replace(/<section class="wrap hero-in"[\s\S]*?<\/section>/, () => hero)
  .replace(/<main class="doc wrap light" id="main">[\s\S]*?<\/main>/, () => main);

const out = join(root, 'public/paper.html');
if (process.argv.includes('--check')) {
  let have = ''; try { have = readFileSync(out, 'utf8'); } catch { /* not built yet */ }
  if (have !== page) { console.error('public/paper.html is stale. Run: node scripts/build-paper.mjs'); process.exit(1); }
  console.log('paper page is current');
} else { writeFileSync(out, page); console.log('wrote public/paper.html'); }
