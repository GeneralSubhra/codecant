import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findSecrets, redactSecrets, SECRET_RULES } from '../src/secrets.js';

// Fake secrets are joined at runtime so that no secret-shaped string sits in this file.
const a = (n) => 'a'.repeat(n);
const a1 = (n) => 'a1'.repeat(n / 2);
const github = 'gh' + 'p_' + a(36);
const aws = 'AK' + 'IA' + 'A1'.repeat(8);
const rules = (line) => findSecrets(line).map((f) => f.rule);

const SAMPLES = {
  'aws-access-key-id': [aws, 'AS' + 'IA' + 'B2'.repeat(8)],
  'github-token': [...['p', 'o', 'u', 's', 'r'].map((k) => 'gh' + k + '_' + a(36)), 'github' + '_pat_' + a(22)],
  'gitlab-token': ['gl' + 'pat-' + a(20)],
  'slack-token': ['b', 'a', 'p', 'r', 's'].map((k) => 'xo' + 'x' + k + '-' + a1(10)),
  'slack-webhook': ['https://hooks.' + 'slack.com/services/' + 'T000/B000/' + a(24)],
  'stripe-live-key': ['sk' + '_live_' + a(20), 'rk' + '_live_' + a(20)],
  'google-api-key': ['AI' + 'za' + a(35)],
  'anthropic-api-key': ['sk' + '-ant-' + a1(20)],
  'openai-api-key': ['proj', 'svcacct', 'admin'].map((k) => 'sk' + '-' + k + '-' + a1(20)),
  'npm-token': ['np' + 'm_' + a(36)],
  'sendgrid-api-key': ['SG' + '.' + a(22) + '.' + a(43)],
  'private-key': ['', 'RSA ', 'EC ', 'DSA ', 'OPENSSH ', 'ENCRYPTED '].map((k) => '-----BEGIN ' + k + 'PRIVATE' + ' KEY-----'),
};
SAMPLES['private-key'].push('-----BEGIN PGP ' + 'PRIVATE' + ' KEY BLOCK-----');

test('findSecrets matches every rule', () => {
  assert.deepEqual(Object.keys(SAMPLES), SECRET_RULES.map((r) => r.id));
  for (const [id, samples] of Object.entries(SAMPLES)) {
    for (const secret of samples) assert.deepEqual(rules(`key = "${secret}";`), [id], id);
  }
});

test('findSecrets ignores look-alikes', () => {
  for (const line of ['x' + github, 'my_' + aws, aws + 'Z', 'gh' + 'p_' + a(35), 'AI' + 'za' + a(34), 'np' + 'm_' + a(35), 'const total = items.length;']) {
    assert.deepEqual(findSecrets(line), [], line);
  }
});

test('findSecrets ignores a fixed-length key that is one character too long', () => {
  for (const line of ['AI' + 'za' + a(36), 'np' + 'm_' + a(37)]) assert.deepEqual(findSecrets(line), [], line);
});

test('findSecrets ignores placeholders', () => {
  for (const placeholder of [
    'xo' + 'xb-your-bot-token',
    'sk' + '-ant-api03-your-key-goes-here',
    'AK' + 'IA' + 'IOSFODNN7' + 'EXAMPLE',
    '.sk' + '-admin-dashboard-sidebar-container',
    'gl' + 'pat-' + 'x'.repeat(20),
  ]) {
    assert.deepEqual(findSecrets(`key = ${placeholder};`), [], placeholder);
  }
});

test('findSecrets does not look past character 10,000', () => {
  assert.deepEqual(rules(' '.repeat(9_900) + github), ['github-token']);
  assert.deepEqual(rules(' '.repeat(10_000) + github), []);
});

test('findSecrets honors the allow marker', () => {
  assert.deepEqual(findSecrets(`${github} // opencant:allow-secret`), []);
});

test('findSecrets redacts, in order of position, the same way every call', () => {
  const line = `${github} ${aws}`;
  const expected = [
    { rule: 'github-token', name: 'GitHub token', redacted: 'ghp_…(40)', fingerprint: 'github-token:ba94fef9' },
    { rule: 'aws-access-key-id', name: 'AWS access key ID', redacted: 'AKIA…(20)', fingerprint: 'aws-access-key-id:869d6b1b' },
  ];
  assert.deepEqual(findSecrets(line), expected);
  assert.deepEqual(findSecrets(line), expected);
  assert.ok(!JSON.stringify(findSecrets(line)).includes(github.slice(4)));
  assert.equal(findSecrets(SAMPLES['private-key'][1])[0].redacted, '-----BEGIN … PRIVATE KEY-----');
});

test('redactSecrets redacts every kind of secret inside other text', () => {
  for (const secret of Object.values(SAMPLES).flat()) {
    for (const text of [`key ${secret}.`, `_${secret}_ and **${secret}**`]) assert.ok(!redactSecrets(text).includes(secret), text);
  }
  assert.equal(redactSecrets(`a ${github} b\n${aws}`), 'a ghp_…(40) b\nAKIA…(20)');
  assert.equal(redactSecrets('nothing to hide'), 'nothing to hide');
});

test('redactSecrets redacts a whole private key, however it is laid out', () => {
  const REDACTED = '-----BEGIN … PRIVATE KEY-----';
  const lines = ['MIIEvQIBADAN', 'c2VjcmV0'];
  for (const header of SAMPLES['private-key']) {
    const footer = header.replace('BEGIN', 'END');
    for (const newline of ['\n', '\r\n', '\\n', ' ', '']) {
      const key = [header, ...lines, footer].join(newline);
      assert.equal(redactSecrets(`before ${key} between ${key} after`), `before ${REDACTED} between ${REDACTED} after`);
      assert.equal(redactSecrets(`before ${[header, ...lines].join(newline)}`), `before ${REDACTED}`);
    }
  }
});

test('redactSecrets redacts a private key glued to a token', () => {
  const [header] = SAMPLES['private-key'];
  for (const id of ['gitlab-token', 'slack-token', 'anthropic-api-key', 'openai-api-key']) {
    const [secret] = SAMPLES[id];
    const out = redactSecrets(`${secret}${header}\nMIIEvQIBADAN\n${header.replace('BEGIN', 'END')} after`);
    assert.ok(!out.includes('MIIEvQIBADAN') && !out.includes(secret), out);
    assert.ok(out.endsWith(' after'), out);
  }
});

test('redactSecrets is fast on a long private key with no footer', () => {
  const [header] = SAMPLES['private-key'];
  for (const body of [a(1_000_000), '-----END '.repeat(110_000), header.repeat(37_000)]) {
    const start = performance.now();
    assert.equal(redactSecrets(header + body), '-----BEGIN … PRIVATE KEY-----');
    assert.ok(performance.now() - start < 1000);
  }
});

test('findSecrets is fast on a huge line', () => {
  const start = performance.now();
  assert.deepEqual(findSecrets(a(200_000)), []);
  assert.ok(performance.now() - start < 500);
});
