import fs from 'node:fs';

export const { version } = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const LEVELS = { critical: 'error', major: 'warning', minor: 'note' };

/** The findings as a SARIF 2.1.0 log, the format GitHub code scanning reads. */
export const toSarif = (findings) => ({
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
  version: '2.1.0',
  runs: [
    {
      tool: {
        driver: {
          name: 'OpenCAnt',
          version,
          rules: [...new Set(findings.map((f) => f.category))].map((category) => ({
            id: `opencant/${category}`,
            shortDescription: { text: `OpenCAnt ${category} finding` },
          })),
        },
      },
      results: findings.map((f) => ({
        ruleId: `opencant/${f.category}`,
        level: LEVELS[f.severity],
        message: { text: `${f.title}\n\n${f.body}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: f.file.split('/').map(encodeURIComponent).join('/') },
              // The line comes from the model, and one line number below 1 makes the whole file invalid.
              region: { startLine: Math.max(1, f.line) },
            },
          },
        ],
      })),
    },
  ],
});
