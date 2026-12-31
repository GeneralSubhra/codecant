const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** Text as literal Markdown: every punctuation character escaped, and no indentation that would start a code block. */
const escapeMarkdown = (s) =>
  String(s)
    .split(/\r\n?|\n/)
    .map((line) => line.trim().replace(/[!-/:-@[-`{-~]/g, '\\$&'))
    .join('  \n');
const markdownLine = (s) => escapeMarkdown(String(s).replace(/\s+/g, ' '));

const scanned = (repo) => (repo.lastScanAt ? `Last scan: ${repo.lastScanAt}` : 'Not scanned yet');

/** `sections` is a list of `{repo, findings}`. */
export function markdownReport(sections, date) {
  const parts = ['# OpenCAnt report', `Created ${date}`];
  for (const { repo, findings } of sections) {
    parts.push(`## ${markdownLine(repo.name)}`, `${scanned(repo)}. Current findings: ${findings.length}.`);
    for (const f of findings) {
      parts.push(`### ${markdownLine(f.title)}`, `${markdownLine(f.severity)}, ${markdownLine(f.category)}, ${markdownLine(`${f.file}:${f.line}`)}`, escapeMarkdown(f.body));
    }
  }
  return `${parts.join('\n\n')}\n`;
}

export function htmlReport(sections, date) {
  const body = sections.map(
    ({ repo, findings }) => `<h2>${escapeHtml(repo.name)}</h2>
<p>${escapeHtml(scanned(repo))}. Current findings: ${findings.length}.</p>
${findings
  .map(
    (f) => `<article>
<h3>${escapeHtml(f.title)}</h3>
<p><strong>${escapeHtml(f.severity)}</strong>, ${escapeHtml(f.category)}, <code>${escapeHtml(`${f.file}:${f.line}`)}</code></p>
<p class="body">${escapeHtml(f.body)}</p>
</article>`,
  )
  .join('\n')}`,
  );
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>OpenCAnt report</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }
article { border-top: 1px solid #ccc; }
.body { white-space: pre-wrap; }
</style>
</head>
<body>
<h1>OpenCAnt report</h1>
<p>Created ${escapeHtml(date)}</p>
${body.join('\n')}
</body>
</html>
`;
}
