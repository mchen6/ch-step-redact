'use strict';
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const {redactLines, TYPES} = require('../lib/rules');
const {CountinghouseError} = require('countinghouse/lib/countinghouse-error');
// the handler as the runtime calls it: (input, ctx), ctx.error the runtime's
const ctx = {error: (code, message, details) => CountinghouseError.module(code, message, details)};
const handler = require('../handlers/redactService/redact');
const redact = Object.assign((input) => handler(input, ctx), handler);
const {cases} = require('./fixtures/lines.json');

// Built at run time so no fixture file holds a string a secret scanner flags.
const GHP = 'ghp_' + 'a1B2'.repeat(9);
const PAT = 'github_pat_' + '11ABCDEFG0'.repeat(3) + '_' + 'xY'.repeat(20);
const textB64url = (s) => Buffer.from(s).toString('base64url');
const JWT = ['eyJ' + 'h'.repeat(17), 'eyJ' + 'y'.repeat(20), 'sig' + 'x'.repeat(40)].join('.');
const BEGIN = '-----BEGIN ' + 'RSA PRIVATE KEY-----';
const END = '-----END ' + 'RSA PRIVATE KEY-----';
const AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';
// Authorization headers and URL credentials are assembled at run time too, so
// no source line looks like a credential to a secret scanner.
const auth = (scheme, value) => ['Author', 'ization: ', scheme, ' ', value].join('');
const userinfo = (user, pass) => [user, pass].join(':');
const KEY_BODY = 'MII' + 'A'.repeat(28);

test('github tokens and bearer headers are masked', () => {
  const r = redactLines([auth('Bear' + 'er', 'abcdefghijklmnop' + '1234'), 'token ' + GHP]);
  assert.deepStrictEqual(r.lines, ['Authorization: <token>', 'token <githubToken>']);
  assert.strictEqual(r.counts.bearerToken, 1);
  assert.strictEqual(r.counts.githubToken, 1);
});

test('every kind of GitHub token is masked: fine-grained, OAuth, app, refresh', () => {
  const lines = [PAT, 'gho_' + 'z'.repeat(36), 'x-access-token:ghs_' + 'Q'.repeat(36) + '@github.com', 'ghu_' + '9'.repeat(36), 'ghr_' + 'r'.repeat(36)];
  const r = redactLines(lines);
  assert.deepStrictEqual(r.lines, ['<githubToken>', '<githubToken>', 'x-access-token:<githubToken>@github.com', '<githubToken>', '<githubToken>']);
  assert.strictEqual(r.counts.githubToken, 5);
});

test('a lower-case bearer is masked too', () => {
  assert.deepStrictEqual(redactLines([auth('bear' + 'er', 'abcdefghijklmnop' + '1234').toLowerCase()]).lines, ['authorization: <token>']);
});

test('a private key block is replaced whole', () => {
  const r = redactLines(['before', BEGIN, KEY_BODY, END, 'after']);
  assert.deepStrictEqual(r.lines, ['before', '<privateKey>', 'after']);
  assert.strictEqual(r.counts.privateKey, 1);
});

test('a private key on one line, as in a JSON value, is replaced whole', () => {
  const r = redactLines([`"key": "${BEGIN}\\n${KEY_BODY}\\n${END}\\n"`]);
  assert.deepStrictEqual(r.lines, ['"key": "<privateKey>\\n"']);
  assert.strictEqual(r.counts.privateKey, 1);
});

test('a private key block with no end masks everything after its start', () => {
  const r = redactLines(['ok', BEGIN, KEY_BODY, 'more key']);
  assert.deepStrictEqual(r.lines, ['ok', '<privateKey>']);
  assert.strictEqual(r.counts.privateKey, 1);
});

test('a jwt is masked', () => {
  const r = redactLines([`cookie session=${JWT}; path=/`]);
  assert.deepStrictEqual(r.lines, ['cookie session=<jwt>; path=/']);
  assert.strictEqual(r.counts.jwt, 1);
});

test('an AWS access key id is masked', () => {
  const r = redactLines([`AWS_ACCESS_KEY_ID=${AWS}`, 'ASIA' + 'ABCDEFGHIJKLMNOP']);
  assert.deepStrictEqual(r.lines, ['AWS_ACCESS_KEY_ID=<awsKey>', '<awsKey>']);
  assert.strictEqual(r.counts.awsKey, 2);
});

test('credentials in a url are masked', () => {
  const r = redactLines([`fetch https://${userinfo('user', 'pw')}@host/x`, `git clone https://${userinfo('x-access', 's3cr3t%40x')}@github.com/o/r.git`]);
  assert.deepStrictEqual(r.lines, ['fetch https://<basicAuth>@host/x', 'git clone https://<basicAuth>@github.com/o/r.git']);
  assert.strictEqual(r.counts.basicAuthUrl, 2);
  // A password that looks like an address is masked as a credential, never half-masked as an e-mail.
  assert.deepStrictEqual(redactLines([`https://${userinfo('bob', 'pw')}@example.com/x`]).lines, ['https://<basicAuth>@example.com/x']);
});

test('the pii rules of the example still hold', () => {
  for (const [input, expected] of cases) {
    assert.deepStrictEqual(redactLines([input]).lines, [expected], JSON.stringify(input));
  }
});

test('counts carry every type, zero included', () => {
  const r = redactLines(['nothing here']);
  assert.deepStrictEqual(Object.keys(r.counts).sort(), [...TYPES].sort());
  assert.deepStrictEqual(TYPES, ['bearerToken', 'githubToken', 'awsKey', 'apiKey', 'secret', 'privateKey', 'jwt', 'basicAuthUrl', 'email', 'ipv4', 'card', 'phone']);
  assert.ok(Object.values(r.counts).every((n) => n === 0));
});

test('no hostile long line takes more than two seconds', () => {
  const lines = [
    '://' + 'a:'.repeat(100000),
    'eyJ' + 'a'.repeat(200000),
    'eyJ' + 'aaaaaaaaaa.'.repeat(20000),
    'ghp_' + 'a'.repeat(200000),
    'Bear' + 'er ' + 'a'.repeat(200000),
    'a'.repeat(200000),
    BEGIN.repeat(5000)
  ];
  const start = Date.now();
  redactLines(lines);
  const ms = Date.now() - start;
  assert.ok(ms < 2000, `took ${ms} ms`);
});

test('handler validates input and returns counts for every type', async () => {
  const {output} = await redact({lines: ['token ' + GHP, 'mail bob.ortiz@example.com']});
  assert.deepStrictEqual(output.lines, ['token <githubToken>', 'mail <email>']);
  assert.deepStrictEqual(Object.keys(output.counts).sort(), [...TYPES].sort());
  assert.strictEqual(output.counts.githubToken, 1);
  assert.strictEqual(output.counts.email, 1);
  for (const bad of [{}, {lines: 'x'}, {lines: ['ok', 7]}, null]) {
    await assert.rejects(redact(bad), (err) => err.code === 'INPUT_REJECTED', JSON.stringify(bad));
  }
});

test('the module is a part: never listed', () => {
  const pkg = require(path.join(__dirname, '..', 'package.json'));
  assert.deepStrictEqual(pkg.countinghouse, {role: 'part'});
});

// From /code-review medium on PR #3.
test('many jwt-like starts on one line stay linear', () => {
  const start = Date.now();
  redactLines(['-eyJ'.repeat(20000), ('eyJ' + 'a'.repeat(12) + '-').repeat(10000)]);
  const ms = Date.now() - start;
  assert.ok(ms < 2000, `took ${ms} ms`);
});

test('a PGP private key block is replaced whole', () => {
  const r = redactLines(['-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----', '', KEY_BODY, '-----END PGP ' + 'PRIVATE KEY BLOCK-----', 'after']);
  assert.deepStrictEqual(r.lines, ['<privateKey>', 'after']);
  assert.strictEqual(r.counts.privateKey, 1);
});

test('URL credentials: long, password-only or user-only are masked; a port and a later @ are not credentials', () => {
  const long = 'p'.repeat(300);
  assert.deepStrictEqual(redactLines([`https://${userinfo('u', long)}@host/x`]).lines, ['https://<basicAuth>@host/x']);
  assert.deepStrictEqual(redactLines([`https://${userinfo('', 'hunter2' + 'hunter2')}@host/x`]).lines, ['https://<basicAuth>@host/x']);
  const r = redactLines(['see https://example.com:443/u/alice@example.com']);
  assert.deepStrictEqual(r.lines, ['see https://example.com:443/u/<email>']);
  assert.strictEqual(r.counts.basicAuthUrl, 0);
});

test('a token used as a URL password is counted once', () => {
  const r = redactLines([`https://${userinfo('x-access-token', GHP)}@github.com/o/r`]);
  assert.deepStrictEqual(r.lines, ['https://<basicAuth>@github.com/o/r']);
  assert.strictEqual(r.counts.basicAuthUrl + r.counts.githubToken, 1);
});

test('Basic and token authorization headers, AWS secret keys, and a GitHub token after a name are masked', () => {
  const r = redactLines([
    auth('Bas' + 'ic', 'dXNlcjpw'.repeat(3) + '=='),
    auth('tok' + 'en', 'f'.repeat(40)),
    'aws_secret_access_key = ' + 'w'.repeat(40),
    'AWS_SECRET_ACCESS_KEY=' + 'W'.repeat(40),
    'GH_TOKEN_' + GHP
  ]);
  assert.deepStrictEqual(r.lines, ['Authorization: <token>', 'Authorization: <token>', 'aws_secret_access_key = <awsKey>', 'AWS_SECRET_ACCESS_KEY=<awsKey>', 'GH_TOKEN_<githubToken>']);
});

// From the reviewer's range review of Tasks 1-7 (task-7b).
test('a digit run that fails the Luhn check is not a card: epoch milliseconds stay', () => {
  const r = redactLines(['at 1794304800000 ms', 'card 4111 1111 1111 1111']);
  assert.deepStrictEqual(r.lines, ['at 1794304800000 ms', 'card <card>']);
  assert.strictEqual(r.counts.card, 1);
});

// (a logger's record keeps its time as epoch milliseconds, and about 1 in 10
// of those passes the Luhn check: masked, the record stops being JSON)
test('an epoch-millisecond time is never a card, Luhn or not: 13 digits from 1, unbroken', () => {
  const luhnOk = (d) => [...d].reverse().reduce((s, c, i) => { let x = Number(c); if (i % 2) { x *= 2; if (x > 9) x -= 9; } return s + x; }, 0) % 10 === 0;
  let t = 1700000000000;
  while (!luhnOk(String(t))) t++;
  const rec = JSON.stringify({level: 50, time: t, msg: 'request failed'});
  const r = redactLines([rec, `at ${t} ms`]);
  assert.deepStrictEqual(r.lines, [rec, `at ${t} ms`]);
  assert.strictEqual(r.counts.card, 0);
  // (a card is still one: 16 digits, 13 from 4, or 13 from 1 written in groups)
  const cards = redactLines(['card 4111 1111 1111 1111', 'card 4222222222222', `card ${String(t).slice(0, 4)} ${String(t).slice(4, 8)} ${String(t).slice(8)}`]);
  assert.deepStrictEqual(cards.lines, ['card <card>', 'card <card>', 'card <card>']);
});

// (the reviewer's case: two records of one failure, one time Luhn-valid)
test('two records a second apart keep their times, so they read alike: 1700000999999 and 1700000000000', () => {
  const recs = [1700000999999, 1700000000000].map((time) => JSON.stringify({level: 50, time, msg: 'worker crashed'}));
  const r = redactLines(recs);
  assert.deepStrictEqual(r.lines, recs);
  assert.ok(r.lines.every((l) => JSON.parse(l).msg === 'worker crashed'));
});

test('a card number in a record\'s other field is still masked', () => {
  const r = redactLines([JSON.stringify({level: 50, time: 1700000999999, card: '4111111111111111', msg: 'charge failed'})]);
  assert.deepStrictEqual(r.lines, ['{"level":50,"time":1700000999999,"card":"<card>","msg":"charge failed"}']);
  assert.strictEqual(r.counts.card, 1);
});

// (from /code-review medium) a time beside another group of digits is kept
// too, and a card after a time is still found
test('a time beside other digits is kept, and a card in groups after a time is still masked', () => {
  const r = redactLines(['t 1700000999999 7', '12 1700000999999', '1700000999999 4111 1111 1111 1111', '1700000999999 4111-1111-1111-1111']);
  assert.deepStrictEqual(r.lines, ['t 1700000999999 7', '12 1700000999999', '1700000999999 <card>', '1700000999999 <card>']);
  assert.strictEqual(r.counts.card, 2);
});

// (the privacy review of the card scan) every group of any candidate is
// masked, overlapping candidates as one: a chance Luhn-valid run beside a
// real card never leaves the card's other groups in view
const luhnOk = (d) => [...d].reverse().reduce((t, c, i) => { let x = Number(c); if (i % 2) { x *= 2; if (x > 9) x -= 9; } return t + x; }, 0) % 10 === 0;
const withCheck = (head) => { for (let c = 0; c < 10; c++) if (luhnOk(`${head}${c}`)) return `${head}${c}`; return null; };
test('a card beside other digits is masked whole: a phone after it, an Amex after a 16, a 16 after an Amex', () => {
  const r = redactLines(['charge failed for 4111 1111 1111 1111 200-555-0102']);
  assert.ok(!/4111|1111/.test(r.lines[0]), r.lines[0]);
  assert.match(r.lines[0], /<card>/);
  for (const line of ['card 4111 1111 1111 1111 3782 822463 10005', 'card 3782 822463 10005 4111 1111 1111 1111']) {
    const out = redactLines([line]).lines[0];
    assert.ok(!/4111|1111|3782|822463|10005/.test(out), out);
  }
});

test('a card with a one-digit group is masked: 4222 2222 2222 2, 4-4-4-4-1, 4 111 111 111 111 111', () => {
  const sixteen = '4111111111111111';
  const seventeen = withCheck('4111111111111111');
  for (const line of ['card 4222 2222 2222 2', `card ${seventeen.slice(0, 4)} ${seventeen.slice(4, 8)} ${seventeen.slice(8, 12)} ${seventeen.slice(12, 16)} ${seventeen.slice(16)}`, `card ${sixteen[0]} ${sixteen.slice(1, 4)} ${sixteen.slice(4, 7)} ${sixteen.slice(7, 10)} ${sixteen.slice(10, 13)} ${sixteen.slice(13)}`]) {
    assert.ok(!/\d{3}/.test(redactLines([line]).lines[0].replace('card ', '')), `${line} -> ${redactLines([line]).lines[0]}`);
  }
});

test('a card written digit by digit is masked, and a card after 100 one-digit groups', () => {
  assert.strictEqual(redactLines(['card 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1']).lines[0], 'card <card>');
  const out = redactLines([`${'1 '.repeat(100)}4111 1111 1111 1111`]).lines[0];
  assert.ok(out.includes('<card>') && !out.includes('4111'), out.slice(-40));
});

test('a 19-digit card written 4-4-4-4-3 whose first 16 also pass the check is masked whole', () => {
  let tail = null;
  for (let t = 100; t < 1000; t++) if (luhnOk(`4111111111111111${t}`)) { tail = String(t); break; }
  assert.strictEqual(redactLines([`card 4111 1111 1111 1111 ${tail}`]).lines[0], 'card <card>');
});

test('UnionPay\'s other range, 81: a 6-13 card is masked, and a pid from 81 before a time is masked too (privacy first); from 60 it stays a time', () => {
  let card = null;
  for (let t = 1000000123400; t < 1000000123500; t++) if (luhnOk(`810000${t}`)) { card = `810000 ${t}`; break; }
  assert.strictEqual(redactLines([`card ${card}`]).lines[0], 'card <card>');
  let pid81 = null;
  for (let p = 810000; p < 810100; p++) if (luhnOk(`${p}1700000999999`)) { pid81 = p; break; }
  assert.strictEqual(redactLines([`pid ${pid81} 1700000999999`]).lines[0], 'pid <card>');
  let pid60 = null;
  for (let p = 600000; p < 600100; p++) if (luhnOk(`${p}1700000999999`)) { pid60 = p; break; }
  assert.strictEqual(redactLines([`pid ${pid60} 1700000999999`]).lines[0], `pid ${pid60} 1700000999999`);
});

test('a UnionPay card written 6-13 is masked; a pid before a time is not a card', () => {
  const head = '622848'; let tail = null;
  for (let t = 1000000123400; t < 1000000123500; t++) if (luhnOk(`${head}${t}`)) { tail = String(t); break; }
  assert.strictEqual(redactLines([`card ${head} ${tail}`]).lines[0], 'card <card>');
  let pid = null;
  for (let p = 123400; p < 123500; p++) if (luhnOk(`${p}1700000999999`)) { pid = p; break; }
  assert.strictEqual(redactLines([`pid ${pid} 1700000999999`]).lines[0], `pid ${pid} 1700000999999`);
});

test('the bounds: 13 to 19 digits; a time is 13 digits from 1 wherever it stands; a card run reads only between non-word characters', () => {
  const nineteen = withCheck('601100099013942400'); const twenty = withCheck('6011000990139424001');
  const twelve = withCheck('41111111111'); const fourteen = withCheck('1111111111111');
  const thirteenFrom2 = withCheck('211111111111');
  assert.strictEqual(redactLines([`n ${nineteen}`]).lines[0], 'n <card>', '19');
  assert.strictEqual(redactLines([`n ${twenty}`]).lines[0], `n ${twenty}`, '20');
  assert.strictEqual(redactLines([`n ${twelve}`]).lines[0], `n ${twelve}`, '12');
  assert.strictEqual(redactLines([`n ${fourteen}`]).lines[0], 'n <card>', '14 from 1 is no time');
  assert.strictEqual(redactLines([`n ${thirteenFrom2}`]).lines[0], 'n <card>', '13 from 2 is no time');
  let p4 = null;
  for (let p = 4100; p < 4200; p++) if (luhnOk(`${p}1700000999999`)) { p4 = p; break; }
  assert.strictEqual(redactLines([`n ${p4} 1700000999999`]).lines[0], `n ${p4} 1700000999999`, 'a time second is still a time, Luhn-valid joined');
  for (const line of ['x4111111111111111', '4111111111111111x']) assert.strictEqual(redactLines([line]).lines[0], line, line);
  // (a 12-digit group in a longer run is no card on its own)
  let pp = null;
  for (let p = 10; p < 100; p++) if (!luhnOk(`${p}${twelve}`)) { pp = p; break; }
  assert.strictEqual(redactLines([`n ${pp} ${twelve}`]).lines[0], `n ${pp} ${twelve}`, '12 in a run');
});

test('overlapping candidates are masked as one: a later one reaching past an earlier one takes its groups too', () => {
  // (five groups of four: the first four a card, the last four another)
  let line = null;
  for (let a = 4000; a < 4100 && line == null; a++) {
    for (let e = 2000; e < 2100; e++) {
      const g = [String(a), '5555', '6666', '7777', String(e)];
      if (luhnOk(g.slice(0, 4).join('')) && luhnOk(g.slice(1).join(''))) { line = `cards ${g.join(' ')}`; break; }
    }
  }
  assert.ok(line != null);
  assert.strictEqual(redactLines([line]).lines[0], 'cards <card>', line);
});

test('a long line of digits within the limit is read and cut, never omitted: one run, and many short groups', () => {
  const r = redactLines([`${'7'.repeat(19990)}x`, `${'0 '.repeat(9990)}`]);
  assert.ok(r.lines[0].startsWith('7777') && r.lines[0].length <= 500 && !r.lines[0].includes('<card>'), r.lines[0].slice(0, 40));
  // (zeros pass the check, so the run is masked, as main masks it)
  assert.ok(!r.lines.some((l) => /omitted/.test(l)), JSON.stringify(r.lines.map((l) => l.slice(0, 40))));
  assert.ok(r.lines[1].includes('<card>'), r.lines[1].slice(0, 40));
});

test('a short bare user before @ is not a credential: git+ssh stays', () => {
  const r = redactLines(['npm error command git --no-replace-objects ls-remote ssh://' + 'git@github.com/o/r.git']);
  assert.deepStrictEqual(r.lines, ['npm error command git --no-replace-objects ls-remote ssh://' + 'git@github.com/o/r.git']);
  assert.strictEqual(r.counts.basicAuthUrl, 0);
});

test('vendor token shapes are masked as apiKey: Slack, Stripe, Google, npm', () => {
  const r = redactLines([
    'SLACK ' + 'xox' + 'b-' + '1234567890-abcdefghij',
    'key ' + 'sk_' + 'live_' + 'a'.repeat(24) + ' and ' + 'sk_' + 'test_' + 'b'.repeat(24),
    'g ' + 'AI' + 'za' + 'C'.repeat(35),
    'n ' + 'np' + 'm_' + 'd'.repeat(36)
  ]);
  assert.deepStrictEqual(r.lines, ['SLACK <apiKey>', 'key <apiKey> and <apiKey>', 'g <apiKey>', 'n <apiKey>']);
  assert.strictEqual(r.counts.apiKey, 5);
});

test('a secret assigned in an environment dump or a command line has its value masked', () => {
  const pw = ['hunt', 'er2'].join('');
  const r = redactLines([
    `DB_PASS${'WORD'}=${pw}`,
    `  api_key: ${pw}x`,
    `curl --data "pass${'wd'}=${pw}"`,
    `"client_sec${'ret'}": "${pw}"`,
    `GITHUB_TOK${'EN'}=<githubToken>`,
    'max_tokens: 5'
  ]);
  assert.deepStrictEqual(r.lines, [
    'DB_PASSWORD=<secret>', '  api_key: <secret>', 'curl --data "passwd=<secret>"', '"client_secret": "<secret>"',
    'GITHUB_TOKEN=<githubToken>', 'max_tokens: 5'
  ]);
  assert.strictEqual(r.counts.secret, 4);
});

// From /code-review medium on PR #30.
test('a card next to an expiry date or another number is still masked; a lone timestamp is not', () => {
  const r = redactLines(['card 4111 1111 1111 1111 12/27', '4111111111111111 1', 'ts 1794304800000 1']);
  assert.deepStrictEqual(r.lines, ['card <card> 12/27', '<card> 1', 'ts 1794304800000 1']);
  assert.strictEqual(r.counts.card, 2);
});

test('a token used as a URL user is masked; a short user name (git@) is not', () => {
  const r = redactLines(['git clone https://' + 'glpat' + '-abcdefghijklmnop@gitlab.com/o/r', 'https://' + 'T'.repeat(30) + '@example.org/x', 'ssh://' + 'git@github.com/o/r.git']);
  assert.deepStrictEqual(r.lines, ['git clone https://<basicAuth>@gitlab.com/o/r', 'https://<basicAuth>@example.org/x', 'ssh://' + 'git@github.com/o/r.git']);
});

test('assigned secrets: quoted values whole, names by word part, error text left alone', () => {
  const pw = ['ab', ';cd'].join('');
  const r = redactLines([
    `pass${'word'}="${pw}"`,
    `pass${'word'}='correct horse'`,
    `SEC${'RET'}_KEY=abcdef`,
    `SEC${'RET'}_KEY_BASE: 0123abcd`,
    'SyntaxError: Unexpected token: )',
    'Invalid token: abc',
    'missing secret: FOO',
    `  - "api_${'key'}": "x1"`
  ]);
  assert.deepStrictEqual(r.lines, [
    'password="<secret>"', "password='<secret>'", 'SECRET_KEY=<secret>', 'SECRET_KEY_BASE: <secret>',
    'SyntaxError: Unexpected token: )', 'Invalid token: abc', 'missing secret: FOO', '  - "api_key": "<secret>"'
  ]);
  assert.strictEqual(r.counts.secret, 5);
});

test('the secret rule stays linear on long joined names', () => {
  const start = Date.now();
  redactLines(['a-'.repeat(100000) + 'token=x', 'tok' + 'en_'.repeat(1) + 'token_'.repeat(30000) + '=x', ('db_pass' + 'word ').repeat(20000)]);
  const ms = Date.now() - start;
  assert.ok(ms < 2000, `took ${ms} ms`);
});

test('every line given back is at most 500 characters, masked before it is cut', async () => {
  const token = `ghp_${'A1b2C3d4E5'.repeat(4)}`;
  const line = `${'x'.repeat(490)} token=${token} and more`;
  const out = redactLines([line, 'short']);
  assert.strictEqual(out.lines[1], 'short');
  assert.ok(out.lines[0].length <= 500, String(out.lines[0].length));
  assert.ok(!out.lines[0].includes('ghp_A1b2'), 'the secret across the cut is masked, not half shown');
  const schema = require('../schema.json');
  const svc = Object.keys(schema).find((k) => schema[k] != null && schema[k].redact != null);
  assert.strictEqual(schema[svc].redact.output.properties.lines.items.maxLength, 500);

  const {output} = await redact({lines: [`${'y'.repeat(25000)} token=${token}`]});
  assert.strictEqual(output.lines[0], `(a line of ${25000 + 1 + token.length + 6} characters, omitted)`, 'a line over 20000 is omitted whole, not refused');
});

test('a cut never splits a surrogate pair', () => {
  const {cutTo} = require('../lib/rules');
  assert.strictEqual(cutTo(`${'a'.repeat(498)}\u{1F600}b`, 500), `${'a'.repeat(498)}\u2026`);
  assert.strictEqual(cutTo(`${'a'.repeat(497)}\u{1F600}bb`, 500), `${'a'.repeat(497)}\u{1F600}\u2026`);
});

// A line over 20000 is omitted whole (the reviewer, round 2): no cut, so no
// secret's head is left, whatever quoting or spaces it has.
const LONG_JWT = `eyJhbGciOiJIUzI1NiJ9.eyJ${'a'.repeat(19470)}.${'s'.repeat(20)}`;
const across = (secret) => {
  // the secret starts a few characters before the 20000th
  const pad = 'x'.repeat(Math.max(0, 20000 - LONG_JWT.length - 2 - 6));
  return `${LONG_JWT} ${pad} ${secret} tail`;
};
for (const [label, secret, leak] of [
  ['a ghp_ token', `ghp_${'A1b2C3d4E5'.repeat(4)}`, /ghp_/],
  ['a quoted password with spaces', 'password="Zq9 Wx7 Kp3 Mn5 Rt8"', /Zq9|Wx7/],
  ['a JSON password', '{"password": "Zq9 Wx7 Kp3 Mn5 Rt8"}', /Zq9|Wx7/],
  ['a single-quoted API key', "API_KEY='Zq9 Wx7 Kp3 Mn5 Rt8'", /Zq9|Wx7/]]) {
  test(`a line over 20000 is omitted whole: nothing of ${label} across the 20000th character is kept`, () => {
    const line = across(secret);
    assert.ok(line.length > 20000 && line.indexOf(secret) < 20000, 'the secret starts before the 20000th character');
    const out = redactLines([line]).lines[0];
    assert.strictEqual(out, `(a line of ${line.length} characters, omitted)`);
    assert.ok(!leak.test(out));
  });
}

// The reviewer's high, 1 (fail-open): a private-key block whose BEGIN line is
// over IN_MAX characters. The line was omitted before the block was looked
// for, so the body lines after it went through unmasked. Blocks are found on
// the full lines, then long lines are omitted.
test('a private key block whose BEGIN line is over IN_MAX characters: its body never passes', () => {
  const {IN_MAX} = require('../lib/rules');
  const long = 'x'.repeat(IN_MAX + 1) + BEGIN;
  const r = redactLines([long, KEY_BODY, KEY_BODY, END + ' after']);
  assert.ok(!r.lines.some((l) => l.includes(KEY_BODY)), JSON.stringify(r.lines));
  assert.strictEqual(r.counts.privateKey, 1);
  assert.deepStrictEqual(r.lines.slice(1), [], 'the block\'s lines are one line, with the long one');
  // an END on a long line closes the block too
  const r2 = redactLines([BEGIN, KEY_BODY, 'y'.repeat(IN_MAX + 1) + END, 'after ' + KEY_BODY.slice(0, 3)]);
  assert.ok(!r2.lines.some((l) => l.includes(KEY_BODY)), JSON.stringify(r2.lines));
  assert.strictEqual(r2.lines[r2.lines.length - 1], 'after MII', 'the block closed at the long line');
});

// The reviewer's high, 2 (partial): an unquoted value stopped at , ; " ',
// leaving the tail in view while the count said masked, and a value starting
// with < was left whole. An unquoted value runs to whitespace or the line's
// end; a value left alone is one an earlier rule's tags make up entirely.
test('an assigned secret is masked to the end of its value: no tail after , ; " \' and no untagged value starting with <', () => {
  const name = 'DB_PASS' + 'WORD';
  for (const sep of [';', ',', '"', "'"]) {
    // (mid-line: at a line's start a value runs to the line's end)
    const r = redactLines([`run ${name}=abc${sep}s3cr3tTAIL next`]);
    assert.deepStrictEqual(r.lines, [`run ${name}=<secret> next`], sep);
    assert.strictEqual(r.counts.secret, 1);
  }
  const lt = redactLines([`${name}=<s3cr3tVALUE`]);
  assert.deepStrictEqual(lt.lines, [`${name}=<secret>`]);
  const ltq = redactLines([`${name}="<s3cr3tVALUE"`]);
  assert.deepStrictEqual(ltq.lines, [`${name}="<secret>"`]);
  // (a value an earlier rule already tagged stays, counted once)
  const tagged = redactLines([`${name}=` + GHP]);
  assert.deepStrictEqual(tagged.lines, [`${name}=<githubToken>`]);
  assert.deepStrictEqual([tagged.counts.githubToken, tagged.counts.secret], [1, 0]);
});

// The reviewer's high, 3 (missed names). Values built at run time.
test('secrets under the names and forms the reviewer listed are masked; their look-alikes are not', () => {
  const v = 's3cr3t' + 'VALUEabc123';
  const masked = [
    [`{"access${'Token'}":"${v}"}`, `{"access${'Token'}":"<secret>"}`],
    [`client${'Secret'}=${v}`, `client${'Secret'}=<secret>`],
    [`api${'Token'}=${v}`, `api${'Token'}=<secret>`],
    [`PGPASS${'WORD'}=${v} psql`, `PGPASS${'WORD'}=<secret> psql`],
    [`MYSQL_${'PWD'}=${v}`, `MYSQL_${'PWD'}=<secret>`],
    [`ACCESS${'TOKEN'}=${v}`, `ACCESS${'TOKEN'}=<secret>`],
    [`db_pwd=${v}`, 'db_pwd=<secret>'],
    [`pass=${v}`, 'pass=<secret>'],
    [`auth=${v}`, 'auth=<secret>'],
    [`credentials=${v}`, 'credentials=<secret>'],
    [`private_${'key'}=${v}`, `private_${'key'}=<secret>`],
    [`//npm.pkg.invalid/:_pass${'word'}=${v}`, `//npm.pkg.invalid/:_pass${'word'}=<secret>`],
    [`//npm.pkg.invalid/:_auth=${v}`, '//npm.pkg.invalid/:_auth=<secret>'],
    [`//npm.pkg.invalid/:_auth${'Token'}=${v}`, `//npm.pkg.invalid/:_auth${'Token'}=<secret>`],
    [`docker login -u me --pass${'word'} ${v}`, `docker login -u me --pass${'word'} <secret>`],
    [`mysql -uroot -p${v} db`, 'mysql -uroot -p<secret> db'],
    [`curl -H "X-Api-${'Key'}: ${v}" https://x.invalid`, `curl -H "X-Api-${'Key'}: <secret>" https://x.invalid`],
    [`curl -H "Author${'ization'}: ${v}xyz" https://x.invalid`, `curl -H "Author${'ization'}: <secret>" https://x.invalid`],
    [`Set-Cookie: session=${v}; Path=/`, 'Set-Cookie: <secret>'],
    [`Cookie: sid=${v}`, 'Cookie: <secret>']
  ];
  for (const [line, want] of masked) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.secret, 1, `${line}: counted once`);
  }
  for (const line of ['max_tokens: 5', 'Unexpected token: )', 'bypass=1', 'author: someone', 'docker run -p 8080:80 img', 'docker run -p8080:80 img', 'tokens=3']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
});

// The reviewer's high, 4 (missed shapes). Built at run time.
test('the token shapes the reviewer listed are masked, each under its type; a commit SHA is not', () => {
  const A = 'aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1b2C';
  const hex40 = '0123456789abcdef'.repeat(3).slice(0, 40);
  const cases = [
    [`push with glpat-${'abcdefghij0123456789'}`, 'push with <apiKey>', 'apiKey'],
    [`key sk-ant-api03-${A}${A}`, 'key <apiKey>', 'apiKey'],
    [`key sk-proj-${A}${A}`, 'key <apiKey>', 'apiKey'],
    [`key sk-${A}x`, 'key <apiKey>', 'apiKey'],
    [`posting to https://hooks.slack.com/services/T${'00000000'}/B${'00000000'}/${'X'.repeat(24)}`, 'posting to <apiKey>', 'apiKey'],
    [`using token ${hex40}`, 'using token <githubToken>', 'githubToken'],
    [`installation v1.${hex40}`, 'installation <githubToken>', 'githubToken'],
    [`key wJalrXUtnFEMI/K7MDENG/bPxRfiCY${'EXAMPLEKEY'}`, 'key <awsKey>', 'awsKey'],
    [`MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7${'MaskedBody'}`, '<privateKey>', 'privateKey']
  ];
  for (const [line, want, type] of cases) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts[type], 1, `${line}: one ${type}`);
  }
  for (const line of [`commit ${hex40}`, `HEAD is now at ${hex40.slice(0, 7)} msg`, 'desk-top sk-1 short', 'MIIFDA']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
});

// The medium on the reviewer's high (A-redact), its findings 1-9: each leak
// it found masked, each over-mask it found left as it was. Built at run time.
test('medium 1: a bare key body is masked through all its lines, not only the first', () => {
  const b64 = (i) => Buffer.alloc(48, i).toString('base64');
  const r = redactLines(['MIIEowIBAAKCAQEA' + b64(7).slice(16), b64(200), b64(90), 'abcd==', 'next']);
  assert.deepStrictEqual(r.lines, ['<privateKey>', 'next']);
  assert.strictEqual(r.counts.privateKey, 1);
});
test('medium 2: headers after curl -v\'s > and < marks, and JSON headers, are masked', () => {
  const v = 's3cr3t' + 'VALUEabc123';
  const basic = 'dXNl' + 'cjpwYXNz';
  for (const [line, want] of [
    [`> Cookie: sid=${v}`, '> Cookie: <secret>'],
    [`< set-cookie: sid=${v}; Path=/`, '< set-cookie: <secret>'],
    [`> X-Api-${'Key'}: ${v}`, `> X-Api-${'Key'}: <secret>`],
    [`> Author${'ization'}: Basic ${basic}`, `> Author${'ization'}: <secret>`],
    [`{"Author${'ization'}": "Basic ${basic}"}`, `{"Author${'ization'}": "<secret>"}`],
    [`{"cookie":"sid=${v}"}`, '{"cookie":"<secret>"}']
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
});
test('medium 3, 4 and 5: quoted flag values, unterminated or escaped quotes, and a key\'s value with spaces are masked whole', () => {
  const v = 's3cr3t' + 'VALUEabc123';
  const pw = 'PASS' + 'WORD';
  for (const [line, want] of [
    [`docker login --pass${'word'} "${v}"`, `docker login --pass${'word'} "<secret>"`],
    [`docker login --pass${'word'} '${v}'`, `docker login --pass${'word'} '<secret>'`],
    [`export DB_${pw}="${v} more`, `export DB_${pw}="<secret>`],
    [`DB_${pw}="ab\\"${v}TAIL"`, `DB_${pw}="<secret>"`],
    [`pass${'word'}: correct horse ${v} staple`, `pass${'word'}: <secret>`],
    [`mysql -uroot -p"my ${v}" db`, 'mysql -uroot -p"<secret>" db']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.secret, 1, line);
  }
});
test('medium 6 and 9b: a bare AWS secret key without / or + is masked; a Basic credential stays a bearerToken', () => {
  const r = redactLines([`key wJalrXUtnFEMIK7MDENGbPxRfiCY12${'EXAMPLEKEY'}`]);
  assert.deepStrictEqual([r.lines, r.counts.awsKey], [['key <awsKey>'], 1]);
  const b = redactLines(['Basic ' + 'aB3/'.repeat(10)]);
  assert.deepStrictEqual([b.lines, b.counts.bearerToken, b.counts.awsKey], [['<token>'], 1, 0]);
});
test('medium 7: an unquoted key in mid-line object syntax is masked', () => {
  const v = 's3cr3t' + 'VALUEabc123';
  assert.deepStrictEqual(redactLines([`{ user: 'bob', pass${'word'}: '${v}' }`]).lines, [`{ user: 'bob', pass${'word'}: '<secret>' }`]);
  assert.deepStrictEqual(redactLines([`const cfg = {token: ${v}}`]).lines, ['const cfg = {token: <secret>}']);
});
test('medium 8: what triage needs stays: PWD, pass tallies, cache and primary keys, a token file\'s path, a path', () => {
  for (const line of ['PWD=/home/runner/work/repo/repo', 'OLDPWD=/home/runner', 'tests pass=10 fail=2', 'cache-key: node-Linux-abc123', '  primary-key: id',
    'reading --token-file /etc/app/tok', 'fatal /home/runner/work/MyRepo22/MyRepo22/srcA.ts:3']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
  assert.deepStrictEqual(redactLines(['mysql -uroot -pS3cret; next']).lines, ['mysql -uroot -p<secret>; next']);
});
test('medium 9a: a value an earlier tag starts has its tail masked too', () => {
  const r = redactLines(['TOKEN=' + GHP + ':tail' + 's3cr3tVALUE']);
  assert.deepStrictEqual(r.lines, ['TOKEN=<githubToken><secret>']);
  assert.deepStrictEqual([r.counts.githubToken, r.counts.secret], [1, 1]);
  assert.deepStrictEqual(redactLines(['x-access-token:' + GHP + '@github.com']).lines, ['x-access-token:<githubToken>@github.com'], 'a URL\'s host stays');
});

test('medium (round 2): a comparison is not an assignment; a key with a long run of spaces stays linear', () => {
  assert.deepStrictEqual(redactLines([`if pass${'word'} == expected:`]).lines, [`if pass${'word'} == expected:`]);
  const {IN_MAX} = require('../lib/rules');
  const t0 = process.hrtime.bigint();
  redactLines(Array(50).fill(('token: ' + ' '.repeat(IN_MAX)).slice(0, IN_MAX)));
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(ms < 2000, `50 lines of "token:" and spaces took ${ms.toFixed(0)} ms`);
});

// The medium's second round: its leaks (three of them regressions of the
// first fix round) and its over-masks. Built at run time.
test('medium round 2: AWS keys at a sentence\'s end, after =, or starting with / or + are masked; a path is not', () => {
  const k = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY';
  for (const [line, want] of [[`Using key ${k}.`, 'Using key <awsKey>.'], [`key +${k.slice(1)} end`, 'key <awsKey> end'],
    [`key /${k.slice(1)} end`, 'key <awsKey> end'], [`MYVAR=${k}`, 'MYVAR=<awsKey>']]) {
    assert.deepStrictEqual(redactLines([line]).lines, [want], line);
  }
  for (const line of ['fatal /home/runner/work/MyRepo22/MyRepo22/srcA.ts:3', 'at /home/runner/work/MyRepo2/MyRepo2/src/AbcDefGh.js:10']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
});
test('medium round 2: mysql -p runs to whitespace; a long quoted value is masked whole; header quotes honour escapes; a timestamped curl -v header', () => {
  const ck = 'Coo' + 'kie';
  for (const [line, want] of [
    ['mysql -u root -pab"cd', 'mysql -u root -p<secret>'],
    [`secret="${'x'.repeat(4100)}TAILSECRET"`, 'secret="<secret>"'],
    [`{"${ck}": "a=b\\"; session=SECRETVAL"}`, `{"${ck}": "<secret>"}`],
    [`2026-11-20T10:00:00.1234567Z > ${ck}: session=abc123`, `2026-11-20T10:00:00.1234567Z > ${ck}: <secret>`],
    // (an unquoted value that is no JSON literal runs to the line's end: the
    // medium's third round, fail closed)
    [`{"X-Api-${'Key'}": abc, "other": 1}`, `{"X-Api-${'Key'}": <secret>}`],
    [`{"pass${'word'}": "ab\\\\"}`, `{"pass${'word'}": "<secret>"}`]
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line.slice(0, 80));
});
test('medium round 2: a YAML block indicator is no value; a bare key body ends before ordinary short lines; weak names keep their tallies and settings', () => {
  const r = redactLines([`pass${'word'}: |`]);
  assert.deepStrictEqual([r.lines, r.counts.secret], [[`pass${'word'}: |`], 0]);
  const body = 'MIIEvQ' + Buffer.alloc(45, 3).toString('base64');
  assert.deepStrictEqual(redactLines([body, 'abc123DEF', 'Error', 'Done', '200']).lines, ['<privateKey>', 'abc123DEF', 'Error', 'Done', '200']);
  for (const line of ['  pass: 10   ', 'pass_count=10 auth_mode=none auth_type=basic', 'git push --no-auth origin']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
});

// The medium's third round: leaks the second round's narrowing opened
// (fail closed where a leak and over-masking conflict). Built at run time.
test('medium round 3: an Anthropic or OpenAI key whole; a JSON Authorization or Cookie value whole; a narrow-wrapped key body whole', () => {
  const b = 'aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zA1b2C3d4E';
  assert.deepStrictEqual(redactLines([`key sk-ant-api03-ab_${b}-tailSECRETtailSECRETtail99AAz-AA`]).lines, ['key <apiKey>']);
  assert.deepStrictEqual(redactLines([`{"Author${'ization'}": Token abcdefghijklmnop1234567890}`]).lines, [`{"Author${'ization'}": <secret>}`]);
  assert.deepStrictEqual(redactLines([`{"Coo${'kie'}": a=1; sessionid=SECRETVALUE}`]).lines, [`{"Coo${'kie'}": <secret>}`]);
  assert.deepStrictEqual(redactLines([`{"X-Api-${'Key'}": 12345, "other": 1}`]).lines, [`{"X-Api-${'Key'}": <secret>, "other": 1}`], 'a JSON literal value stops at its comma');
  const lines = Array.from({length: 6}, (_, i) => Buffer.alloc(45, i + 1).toString('base64'));
  lines[0] = 'MIIEvQ' + lines[0].slice(6);
  const r = redactLines([...lines, 'after']);
  assert.deepStrictEqual(r.lines, ['<privateKey>', 'after'], 'a body wrapped at 60 characters');
});
test('medium round 3: secret names that start with a weak word, and AWS keys with many slashes, are masked; weak-word settings stay', () => {
  const v = 's3cr3t' + 'value';
  for (const [line, want] of [[`AUTH_KEY=${v}`, 'AUTH_KEY=<secret>'], [`auth_key: ${v}`, 'auth_key: <secret>'], [`PASS_PHRASE=${v}`, 'PASS_PHRASE=<secret>'], [`--auth-key ${v}`, '--auth-key <secret>']]) {
    assert.deepStrictEqual(redactLines([line]).lines, [want], line);
  }
  for (const line of ['pass_count=10 auth_mode=none auth_type=basic']) assert.deepStrictEqual(redactLines([line]).lines, [line]);
  const k = 'wJa/rXU/nFE/I/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY';
  assert.deepStrictEqual(redactLines([`Using key ${k}.`]).lines, ['Using key <awsKey>.']);
});
// (A-redact-2, the reviewer's leftover: a shell value ending in a backslash
// before its quote now fails closed, to the next quote)
test('medium round 3: a backslash in a single-quoted header ends nothing early: fails closed to the next quote', () => {
  assert.deepStrictEqual(redactLines([`curl -H 'X-Api-${'Key'}: a\\' -H 'X-Other: plain'`]).lines, [`curl -H 'X-Api-${'Key'}: <secret>'X-Other: plain'`]);
});

// The medium's fourth round: leaks the third round's boundaries opened, each
// back to the widest safe form. Built at run time.
test('medium round 4: an AWS key next to - or _ is masked; a body after a wide first line is masked; escaped single quotes outside a shell -H', () => {
  const k = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY';
  for (const line of [`key-${k}`, `secret_${k}`, `${k}_old`, `x ${k}-`, `sk-svcacct-${k}-tail`]) {
    assert.ok(!redactLines([line]).lines[0].includes(k), line);
  }
  const wide = 'MII' + Buffer.alloc(51, 9).toString('base64').slice(0, 67);
  const rows = [1, 2, 3].map((i) => Buffer.alloc(48, i).toString('base64'));
  assert.deepStrictEqual(redactLines([wide, ...rows, 'after']).lines, ['<privateKey>', 'after']);
  const r = redactLines([`headers = {'Author${'ization'}': 'Bearer it\\'sAsecretvalue'}`]);
  assert.ok(!r.lines[0].includes('sAsecretvalue'), r.lines[0]);
});
test('medium round 4: a JSON literal stops a value only before , } ] or the end; settings under weak names keep digits and booleans; AUTH_HEADER is a secret', () => {
  const ck = 'Coo' + 'kie';
  assert.deepStrictEqual(redactLines([`{"${ck}": 1 sessionid=abcdef123456}`]).lines, [`{"${ck}": <secret>}`]);
  assert.deepStrictEqual(redactLines([`{"X-Api-${'Key'}": abc, "note": "x"}`]).lines, [`{"X-Api-${'Key'}": <secret>}`]);
  for (const line of ['pass_num=5', 'auth_disabled=true']) assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  assert.deepStrictEqual(redactLines([`AUTH_HEADER="ApiKey s3cr3tvaluehere"`]).lines, ['AUTH_HEADER="<secret>"']);
  assert.deepStrictEqual(redactLines([`auth_user=admin:s3cr3tpw`]).lines, ['auth_user=<secret>']);
});

// The reviewer's re-probe of #4, 1: a name skipped as a setting, a tally or a
// block indicator consumed its whole value; a value opening a quote that
// never closes swallowed the rest of the line, and a secret after it passed.
// A skip consumes only the name and its = or :, so the scan goes on.
test('a skipped name never swallows the secret after it', () => {
  const v = 'S3CRT' + 'value';
  for (const [line, want] of [
    [`auth_mode="x pass${'word'}=${v}`, `auth_mode="x pass${'word'}=<secret>`],
    [`pass=10 "unclosed pass${'word'}=${v}`, `pass=10 "unclosed pass${'word'}=<secret>`],
    [`--auth-mode "x --pass${'word'} ${v}`, `--auth-mode "x --pass${'word'} <secret>`]
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
});
test('ch-step-redact exports its private key markers, for ch-step-log-clean to match', () => {
  const {KEY_BEGIN, KEY_END} = require('../lib/rules');
  assert.ok(KEY_BEGIN instanceof RegExp && KEY_END instanceof RegExp);
});

// The reviewer's re-probe of 6342ebc (round 4's skip for weak-word
// settings): a name that holds a strong word, or ends in a secret's word, is
// never skipped, and the skip is only for booleans and short numbers.
test('a weak-word name that is a secret keeps its value masked, digits and all', () => {
  const n = '8472619305' + '8472619305';
  for (const line of [`AUTH_TOKEN=${n}`, `DB_AUTH_TOKEN=${n}`, `AUTH_SECRET=${n}`, `AUTH_PASS${'WORD'}=${n}`, `AUTH_API_KEY=${n}`,
    `auth_key=${n}`, 'PASS_CODE=482913', 'pass_phrase=1234567890', 'auth-pin=0042', `"auth_token": ${n}`, `auth_token: ${n}`]) {
    const out = redactLines([line]).lines[0];
    assert.ok(!/\d{4}/.test(out), `${line} -> ${out}`);
  }
  for (const line of ['pass_num=5', 'auth_disabled=true', 'auth_retries=3', 'pass=10']) assert.deepStrictEqual(redactLines([line]).lines, [line], line);
});

// (A-redact-2's values are assembled at run time from parts, so no source
// line looks like a credential to a secret scanner: a user and its
// password, a key's body)
const userPass = (user, pass) => [user, pass].join(':');
const lowBody = (n) => 'ab12'.repeat(Math.ceil(n / 4)).slice(0, n);
// (a name and its value, joined in code: no literal in the source pairs a
// secret-sounding name with a value)
const kv = (name, sep, value) => [name, value].join(sep);

// A-redact-2 (the reviewer's follow-up, release 1): the pattern additions
// from the reviewer's boundary probe. Each case must lose its sentinel.
test('A-redact-2: the forms and shapes the boundary probe found leaking are masked', () => {
  const S = 'S3CRT' + 'value';
  const A = lowBody(36);
  const U = 'us' + 'er';
  const cases = [
    ['docker login', '-p', S].join(' '), ['sshpass', '-p', S, 'ssh x'].join(' '), ['curl', '-u', userPass(U, S), 'https://x.invalid'].join(' '),
    ['curl', '--user', userPass(U, S), 'https://x.invalid'].join(' '),
    `echo X-Api-${'Key'}: ${S}`, `{ Author${'ization'}: '${S}RawToken' }`, `author${'ization'}=${S}`, `echo config: pass${'word'}: ${S}`,
    `tokens=${S}`, `secrets=${S}`, `passphrase=${S}`, `signing_key=${S}`, `access_key=${S}`, `encryption_key=${S}`, `master_key=${S}`,
    'b3BlbnNzaC1rZXktdjE' + Buffer.alloc(36, 0x41).toString('base64') + S,
    'hf_' + S + A, 'dop_' + 'v1_' + S + A + A, 'Account' + 'Key=' + S + A + A + '==',
    ['Default' + 'EndpointsProtocol=https', 'AccountName=x', 'Account' + 'Key=' + S + A + '==', 'EndpointSuffix=core.windows.net'].join(';'),
    'SharedAccess' + 'Signature=sv=2020&' + 'sig=' + S + A, 'https://x.invalid/?' + 'sig=' + S + '&se=2026'
  ];
  for (const line of cases) {
    const out = redactLines([line]).lines[0];
    assert.ok(!out.includes('S3CRT'), `${line} -> ${out}`);
  }
  // the reviewer's two leftovers from #4, failing closed
  for (const line of [`curl -H 'X-Api-${'Key'}: abc\\' ${S}'`, `"X-Api-${'Key'}": 1e5, "x": "${S}"`]) {
    const out = redactLines([line]).lines[0];
    assert.ok(!out.includes('S3CRT'), `${line} -> ${out}`);
  }
  // what triage needs stays
  for (const line of [kv('Invalid token', ': ', 'abc'), kv('missing secret', ': ', 'FOO'), kv('tokens', '=', '3'), kv('max_tokens', '=', 'KEEP'), kv('num_tokens', '=', 'KEEP'),
    kv('Unexpected token', ': ', ') KEEP'), ['Cache', 'key:', ['node', 'cache', 'Linux', 'npm', '0123456789abcdef'].join('-'), 'KEEP'].join(' '), 'docker run -p 8080:80 img', 'Run actions/checkout@v4 KEEP']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
});

// The reviewer's ruling on A-redact-2: a tail after an earlier tag is kept
// only when it looks like a URL's host; otherwise it is masked too.
test('A-redact-2: a tail after a tag is kept only as a URL host', () => {
  const r = redactLines([`pass${'word'}=<basicAuth>@S3CRT` + 'value']);
  assert.ok(!r.lines[0].includes('S3CRT'), r.lines[0]);
  const GH = 'ghp_' + 'a1B2'.repeat(9);
  for (const host of ['github.com/o/r.git', 'github.com', 'localhost:8080/x', 'git.example.invalid:443']) {
    assert.deepStrictEqual(redactLines([`x-access-token:${GH}@${host}`]).lines, [`x-access-token:<githubToken>@${host}`], host);
  }
});

// The medium on A-redact-2: its regression, the new forms' leaks, and their
// over-masks. Built at run time.
test('A-redact-2 medium: a value with no ASCII letter or digit is still a secret; the new forms mask what they meant to', () => {
  const pw = 'pass' + 'word';
  const leak = [`${pw}=\u043f\u0430\u0440\u043e\u043b\u044c\u5bc6\u7801`, `DB_PASS${'WORD'}=!@#$%^&*`, `export API_TOKEN="\u20ac\u20ac\u20ac\u20ac"`,
    `echo "${pw}: hunter2S3"`, `config(${pw}: hunter2S3)`, `echo ${pw}:hunter2S3`, 'echo ' + kv('passphrase', ': ', 'correct horse battery S3'), 
    'sshpass -p' + 'S3' + lowBody(8) + ' ssh host', ['docker login -u bot', '-p', '-X' + 'S3' + lowBody(6), 'registry'].join(' '),
    'curl --user=' + userPass('adm' + 'in', 'S3' + lowBody(6)), 'curl -u' + userPass('adm' + 'in', 'S3' + lowBody(6)),
    'curl -u ' + userPass('', 'S3' + lowBody(8)), 'curl -u "' + userPass('adm' + 'in', 'pa ss S3' + lowBody(4)) + '"',
    "curl -H '" + kv('X-Auth-Token', ': ', "a\\'b\\'S3") + "'", '?sv=2022&' + kv('SIG', '=', 'S3' + lowBody(6)), '?sv=2022%26' + 'sig%3D' + 'S3' + lowBody(6), 'doo_' + 'v1_' + 'S3' + lowBody(64), 'dor_' + 'v1_' + 'S3' + lowBody(64)];
  for (const line of leak) {
    const out = redactLines([line]).lines[0];
    assert.ok(!/S3|\u043f\u0430\u0440\u043e\u043b\u044c|!@#\$|\u20ac/.test(out), `${line} -> ${out}`);
  }
});
test('A-redact-2 medium: what triage needs stays', () => {
  for (const line of ['docker run -p 3306:3306 --name db mysql', 'mysql -u root -p mydb', 'docker run --user 1001:121 node:22 npm test',
    'Error: Missing header, ' + kv('Authorization', ': ', 'required for /api/v1/runs (status 401, run 42)'), 'Tests: 3 passed, ' + kv('cookie', ': ', 'jar loaded, retries 2'),
    kv('--authorization-mode', '=', 'Node,RBAC'), kv('authorization_endpoint', '=', 'https://x.invalid/auth'), kv('max-tokens', '=', '16384'),
    kv('tokens_used', '=', '1500'), kv('secrets', ': ', 'inherit'), kv('master_key_rotation_enabled', '=', 'true')]) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
  // (sshpass's own -p, not ssh's port after it)
  assert.deepStrictEqual(redactLines([['sshpass', '-p', 'S3' + lowBody(6), 'ssh -p 2222 host'].join(' ')]).lines, ['sshpass -p <secret> ssh -p 2222 host']);
});

// The reviewer's pre-work high on pack 1 (R1, R2): built at run time, a value
// plainly fake.
const FAKE = ['FAKE', 'value', 'ZZ9'].join('-');
const leaked = (lines) => lines.filter((l) => l.includes('FAKE'));

test('R1: a secret name inside escaped JSON (\\"name\\":\\"value\\") is masked, its value whole', () => {
  const lines = [
    `AssertionError: expected response "{\\"access_token\\":\\"${FAKE}\\",\\"expires_in\\":3599}" to equal ...`,
    `panic: unexpected body "{\\"refresh_token\\":\\"${FAKE}\\"}"`,
    `    Expected: "{\\"password\\":\\"${FAKE}\\"}"`,
    `Error: request failed with body {\\"api_key\\":\\"${FAKE}\\"}`,
    `TypeError: bad payload "{\\"client_secret\\":\\"${FAKE}\\"}"`,
    `{"level":50,"time":1,"pid":1,"msg":"token exchange failed: {\\"access_token\\":\\"${FAKE}\\"}"}`,
    // a single-quoted escape too
    `Error: {\\'api_key\\':\\'${FAKE}\\'}`
  ];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  // (the rest of the line stays: the field after it, and the quotes)
  assert.ok(r.lines[0].includes('\\"access_token\\":\\"<secret>\\",\\"expires_in\\":3599'), r.lines[0]);
  assert.strictEqual(r.lines[2], '    Expected: "{\\"password\\":\\"<secret>\\"}"');
});

test('R1: an escaped quoted value is masked whole, not its first word', () => {
  const words = ['FAKE', 'two', 'three'].join(' ');
  const lines = [
    `{"level":50,"time":1,"msg":"login failed password=\\"${words}\\""}`,
    `Error: {"cmd":"login --password \\"${words}\\""}`
  ];
  const r = redactLines(lines);
  for (const l of r.lines) assert.ok(!/FAKE|two|three/.test(l), l);
  assert.ok(r.lines[0].includes('password=\\"<secret>\\"'), r.lines[0]);
  assert.ok(r.lines[1].includes('--password \\"<secret>\\"'), r.lines[1]);
});

test('R1: an escape inside a real JSON string still ends at its own quote', () => {
  const r = redactLines([`{"password":"${FAKE}\\"tail","user":"kept"}`]);
  assert.strictEqual(r.lines[0], '{"password":"<secret>","user":"kept"}');
});

test('R2: a GitHub Actions marker at the line\'s start is the line\'s start for every anchored rule', () => {
  const lines = [
    `##[error]password: ${FAKE}`,
    `##[error]api_key: ${FAKE}`,
    `##[warning]X-Api-Key: ${FAKE}`,
    `##[debug]password: ${FAKE}`,
    `##[debug]X-Auth-Token: ${FAKE}`,
    `##[notice]Cookie: session=${FAKE}`,
    `##[command]mysql -uroot -p${FAKE} app`,
    `##[command]/usr/bin/mysql -uroot -p${FAKE} app`
  ];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  // (the marker kept)
  assert.strictEqual(r.lines[0], '##[error]password: <secret>');
  assert.strictEqual(r.lines[6], '##[command]mysql -uroot -p<secret> app');
  // (a marker is no secret, and text after one is triage's as before)
  assert.deepStrictEqual(redactLines(['##[error]Process completed with exit code 1.']).lines, ['##[error]Process completed with exit code 1.']);
});

test('R1 medium: an escaped quoted value with more after it is masked to the line\'s end, never to its first close', () => {
  const lines = [
    `password=\\"abc\\"${FAKE}`,
    `--password \\'pa\\'${FAKE}`,
    `api_key: \\"\\" ${FAKE}`,
    `echo password: \\"a\\" ${FAKE}`,
    // (an escaped quote inside the escaped value: \\\\\\" is the inner string's own)
    `{\\"password\\":\\"ab\\\\\\"cd ${FAKE}\\"}`
  ];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  assert.strictEqual(r.lines[4], '{\\"password\\":\\"<secret>\\"}');
});

test('R1 medium: a header name inside escaped JSON is a header', () => {
  const tok = ['tok', 'en'].join('');
  const r = redactLines([`{\\"Authorization\\":\\"${tok} ${FAKE}\\"}`, `{\\"Cookie\\":\\"sid=${FAKE}\\"}`, `{\\"X-Api-Key\\":\\"${FAKE}\\",\\"n\\":1}`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  assert.strictEqual(r.lines[2], '{\\"X-Api-Key\\":\\"<secret>\\",\\"n\\":1}');
});

test('R2 medium: after a marker, a bare Token: or Secret: is error text, as mid-line; key bodies after markers are masked', () => {
  const kept = ['##[error]Token: expired, run gh auth login', '##[error]Secret: MY_KEY is not set in this repository'];
  assert.deepStrictEqual(redactLines(kept).lines, kept);
  // (a key body printed by debug logging, a marker on every line)
  const body = ['abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', 'zyxwvuQ9=='];
  const lines = ['##[debug]M' + 'IIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7', ...body.map((b) => `##[debug]${b}`), '##[debug]done'];
  const r = redactLines(lines);
  for (const b of body) assert.ok(!r.lines.some((l) => l.includes(b.slice(0, 20))), JSON.stringify(r.lines));
  assert.deepStrictEqual(r.lines, ['##[debug]<privateKey>', '##[debug]done']);
});

test('R2 medium 2: after a marker, a bare token or secret with a one-word value is still a secret; prose stays', () => {
  const r = redactLines([`##[debug]token: ${FAKE}`, `##[warning]Credentials: deploy:${FAKE}`, `##[debug]secret: ${FAKE}`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  const prose = ['##[error]Token: expired, run gh auth login', '##[error]Secret: MY_KEY is not set in this repository'];
  assert.deepStrictEqual(redactLines(prose).lines, prose);
});

test('R1 medium 2: a header value in escaped quotes closes only where a value can end', () => {
  const r = redactLines([`{\\"Cookie\\":\\"a\\"sid=${FAKE}\\"}`, `msg="headers { Cookie: \\"sid=${FAKE}\\" }"`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
});

// The reviewer's high on #11 (F4, F6).
test('F4: a secret flag with = and spaces masks its value, not the =', () => {
  const r = redactLines([`##[error]--password = ${FAKE}`, `login --password = ${FAKE}`, `login --token =${FAKE}`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
});

test('F6a: a secret-named key with an array or object value is masked whole, plain or escaped', () => {
  const two = `${FAKE} second ${FAKE}`;
  const lines = [
    `Error: body {"password": ["${two}"], "n": 1}`,
    `Error: body {"api_key":{"inner":"${two}"},"user":"bob"}`,
    `Error: body {\\"client_secret\\":[\\"${two}\\"],\\"n\\":1}`,
    `Error: body {\\"token\\":{\\"inner\\":\\"a ] } ${two}\\"}}`,
    `Error: body {"secret": [ "${two}" `
  ];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  // (to its own close bracket: what follows stays)
  assert.strictEqual(r.lines[0], 'Error: body {"password": <secret>, "n": 1}');
  assert.ok(r.lines[1].endsWith(',"user":"bob"}'), r.lines[1]);
});

test('F6b: after a marker the prose exemption keeps only an unquoted value', () => {
  const r = redactLines([`##[debug]secret: "${FAKE} more words"`, `##[debug]token: '${FAKE} x'`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
});

test('F6a medium: a bracketed value never ends short: more after its close, mismatched brackets, an escaped backslash before a close', () => {
  const lines = [
    `password=[ab]${FAKE}`,
    `login --password [x]${FAKE}`,
    `password: {x} ${FAKE} more`,
    `{"password": ["a" } , "${FAKE}" ]}`,
    `"password": [a} ${FAKE}]`,
    `{\\"password\\":[\\"a\\\\\\\\\\",\\"x ] ${FAKE}\\"]}`
  ];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
});

test('F6b medium: after a marker a bracketed value is no prose', () => {
  const r = redactLines([`##[debug]token: ["${FAKE} more"]`, `##[debug]secret: [${FAKE} x]`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
});

test('F6a medium: kept names with many bracket openers stay linear; a bracketed tag is not counted again', () => {
  for (const unit of ['pass_mode=["a" ', '{"pass_mode":[', '{pass_mode:[']) {
    const t = Date.now();
    redactLines([unit.repeat(Math.floor(19000 / unit.length))]);
    assert.ok(Date.now() - t < 200, `${unit}: ${Date.now() - t} ms`);
  }
  const r = redactLines([`token=[${GHP}]`]);
  assert.strictEqual(r.lines[0], 'token=[<githubToken>]');
  assert.strictEqual(r.counts.secret, 0);
});

test('F6a medium: an inner string\'s own escaped quote (\\\\\\" at the escaped level) never closes it', () => {
  const r = redactLines([`Error: body {\\"secret\\":{\\"inner\\":\\"a\\\\\\"_} ${FAKE}=]}\\"}}`, `Error: body {\\"api_key\\":[\\"b\\\\\\"] '${FAKE};\\"],\\"n\\":1}`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  assert.ok(r.lines[1].endsWith(',\\"n\\":1}'), r.lines[1]);
});

test('F6a medium 2: a quote right after a bracket\'s close is no end; an unclosed bracket around a tag is masked', () => {
  const lines = [`password=[x]" s3 ${FAKE}"`, `login --password [x]' a ${FAKE}'`, `{"secret": ["x", "y"]"${FAKE} q"}`, `password={"a":1}'s ${FAKE}'`, `token=[<githubToken>${FAKE}`];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
});

test('basic-auth URL: a user part holding @, and a password holding /, are masked to the authority\'s last @', () => {
  const pw = ['hunter', '2'].join('');
  const lines = [`postgres://svc@corp.com:${pw}${FAKE}@db:5432/app`, `https://ci@corp.com:Passw0rd${FAKE}@localhost/x`, `https://u:pa/ss${FAKE}@host.com`];
  const r = redactLines(lines);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  assert.strictEqual(r.lines[0], 'postgres://<basicAuth>@db:5432/app');
  // (a port and a path with an @ after it is no password: the URL stays)
  assert.deepStrictEqual(redactLines(['npm http fetch GET 200 https://registry.npmjs.org:443/@babel/core 12ms']).lines, ['npm http fetch GET 200 https://registry.npmjs.org:443/@babel/core 12ms']);
});

test('NAME_END: text ending in a secret\'s name, Bearer or Basic (for ch-step-log-clean)', () => {
  const {NAME_END} = require('../lib/rules');
  for (const t of ['--password', 'x Bearer', 'basic', 'DB_PASSWORD', 'api_key', 'auth', 'pwd', 'X-Auth-Token', 'credentials']) assert.ok(NAME_END.test(t), t);
  for (const t of ['passwordless_mode_x', 'hello', 'tokenizer', 'abc123']) assert.ok(!NAME_END.test(t), t);
});

test('a password after an address and a colon, before the next @, is masked (svc@corp.com:<pw>@db:5432/app)', () => {
  const pw = ['hunter', '2'].join('') + FAKE;
  const r = redactLines([`Error: svc@corp.com:${pw}@db:5432/app`, `connect ci@corp.com:${pw}@localhost failed`]);
  assert.deepStrictEqual(leaked(r.lines), [], JSON.stringify(r.lines));
  assert.strictEqual(r.lines[0], 'Error: <email>:<basicAuth>@db:5432/app');
  // (an address then a colon and words, with no @ after: prose, kept)
  assert.deepStrictEqual(redactLines(['mail bob@corp.com: the build failed']).lines, ['mail <email>: the build failed']);
});

// A card with its groups joined by a dot, two spaces, a tab or " - " -- not
// only by one space or one dash -- is masked: a stretch of groups joined by
// one and the same such separator is a card when whole (13-19 digits, the
// Luhn check, not a time). Measured on 129 CI logs of 7 repositories (86,748
// lines): no line changes; on long rows of decimals, versions or two-spaced
// numbers, nothing is masked; a short row joined by one such separator whose
// digits add up to 13-19 passes the check about one time in ten (below).
const SEPARATED = [[withCheck('411111111111111'), [4, 4, 4, 4]], [withCheck('37828224631000'), [4, 6, 5]], [withCheck('3056930902590'), [4, 6, 4]], [withCheck('400000000000000000'), [4, 4, 4, 4, 3]]];
const grouped = (digits, sizes, sep) => { const out = []; let at = 0; for (const s of sizes) { out.push(digits.slice(at, at + s)); at += s; } return out.join(sep); };
for (const sep of ['.', '  ', '\t', ' - ']) {
  test(`a card whose groups a ${JSON.stringify(sep)} joins is masked: alone, in text, beside other numbers`, () => {
    for (const [digits, sizes] of SEPARATED) {
      const c = grouped(digits, sizes, sep);
      for (const [line, want] of [[c, '<card>'], [`card: ${c} exp 12/29`, 'card: <card> exp 12/29'], [`7 ${c} 3`, '7 <card> 3'], [`id 1 2 ${c} 9 8`, 'id 1 2 <card> 9 8']]) {
        assert.strictEqual(redactLines([line]).lines[0], want, JSON.stringify(line));
      }
    }
  });
}

test('long rows of decimals, versions and two-spaced numbers are no card', () => {
  for (const row of ['0.42 13.07 7.91 102.55 6.30 88.12 4.04 19.99 250.10 3.33 71.25 9.80', '12.50  7.25  103.75  4.00  66.10  8.95  21.40  5.55',
    '1532  88  40211  7  9034  615  23  70011  402  9  1288  56', '1.2.3 4.10.0 0.21.7 22.3.1 3.0.12 1.14.2']) {
    assert.strictEqual(redactLines([row]).lines[0], row);
  }
});

test('a known over-masking: a short row joined by one dot or one tab whose 13-19 digits pass the check reads as a card', () => {
  const dotted = grouped(withCheck('48213071955271'), [4, 5, 6], '.');
  const tabbed = grouped(withCheck('902177435610'), [4, 3, 5, 1], '\t');
  assert.deepStrictEqual(redactLines([dotted, tabbed]).lines, ['<card>', '<card>']);
});

// (the review's findings, pinned)
test('a card beside a stretch a wide separator joins is masked whole: never its other groups left in view', () => {
  const card = '4111 1111 1111 1111';
  // (a neighbour whose join with the card's last group, or its first, passes the check: the stretch is a candidate)
  for (const sep of ['\t', '  ', ' - ']) {
    const after = withCheck('111123456789').slice(4);
    // (a digit before 4111 that makes the join pass)
    const before = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'].map((c) => `92345678${c}`).find((h) => luhnOk(`${h}4111`));
    assert.ok(luhnOk(`1111${after}`) && luhnOk(`${before}4111`), 'the joins pass the check');
    for (const [line, want] of [[`${card}${sep}${after}`, '<card>'], [`${before}${sep}${card}`, '<card>']]) {
      assert.strictEqual(redactLines([line]).lines[0], want, JSON.stringify(line));
    }
  }
  // (two cards with a number between them, each separator: both masked, never a group of either in view)
  for (const sep of ['\t', '  ', ' - ', '.']) {
    const out = redactLines([`${card}${sep}92345674${sep}${card}`]).lines[0];
    assert.ok(!/1111/.test(out) && (out.match(/<card>/g) || []).length >= 1, `${JSON.stringify(sep)} -> ${JSON.stringify(out)}`);
  }
  assert.strictEqual(redactLines([`${card}.23456789`]).lines[0], '<card>.23456789');
  assert.deepStrictEqual(redactLines(['4111 1111 1111 1111\t2345678908']).lines, ['<card>']);
});

test('an epoch-millisecond time joined to another number by a dot or a tab is still a time, never a card', () => {
  // (each joined so it passes the check: only the time keeps it from being a card)
  const tail = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'].map((c) => `4${c}`).find((t) => luhnOk(`1733011200007${t}`));
  for (const line of ['1733011200001.5', 'ts=1733011200001.5', '1733011200007\t200', `1733011200007  ${tail}`]) {
    assert.ok(luhnOk(line.replace(/\D/g, '')) || line.includes('200'), line);
    assert.strictEqual(redactLines([line]).lines[0], line);
  }
});

test('UnionPay\'s 6-13 is a card however its groups are joined, its 13 a time or not: privacy first, as with one space', () => {
  const head = '621483';
  // (a 13 that makes the 19 pass the check: one plain, one shaped as a time)
  const passing = (stem) => ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'].map((c) => `${stem}${c}`).find((b) => luhnOk(head + b));
  for (const sep of ['.', '\t', '  ', ' - ']) {
    for (const body of [passing('723456789010'), passing('173306242361')]) {
      assert.strictEqual(redactLines([`${head}${sep}${body}`]).lines[0], '<card>', `${JSON.stringify(sep)} ${body}`);
    }
  }
});

test('a decimal joined by one dot is never a card, whatever its digits; a dotted card has three groups or more', () => {
  const d = withCheck('123456789012345');
  // (its fraction alone under 13 digits: only the joined decimal could read as a card)
  for (const line of [`${d.slice(0, 7)}.${d.slice(7)}`, `{"ms":${d.slice(0, 4)}.${d.slice(4)}}`]) assert.strictEqual(redactLines([line]).lines[0], line);
  assert.strictEqual(redactLines([`${d.slice(0, 4)}.${d.slice(4, 10)}.${d.slice(10)}`]).lines[0], '<card>');
});

// 1.1: the redaction notes' items. Values built at run time.
test('a JWT right after a word character is masked; the word before it stays', () => {
  for (const [line, want] of [[`token${JWT}`, 'token<jwt>'], [`x_${JWT} next`, 'x_<jwt> next'], [`id=abc${JWT}`, 'id=abc<jwt>']]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 1, line);
  }
});
test('a JWT that Bearer, a URL\'s userinfo or an address takes is masked whole', () => {
  for (const [line, want] of [
    [`Bearer abc123${JWT}`, '<token>'],
    [`https://abc123${JWT}@h.invalid/`, 'https://<basicAuth>@h.invalid/'],
    [`mail abc123${JWT}@h.invalid`, 'mail <email>']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 0, line);
  }
});
test('a raw @ in a URL password is masked to the authority\'s last @', () => {
  const pw = 'Zq9' + 'Wx7ab';
  for (const [line, want] of [
    [`https://${userinfo('user', pw + '@x')}@db.example.invalid/x`, 'https://<basicAuth>@db.example.invalid/x'],
    [`https://${userinfo('user', 'p@' + pw)}@db.example.invalid`, 'https://<basicAuth>@db.example.invalid'],
    [`postgres://${userinfo('u', 'a@b')}@host.invalid:5432/db`, 'postgres://<basicAuth>@host.invalid:5432/db'],
    [`git clone https://${userinfo('u', pw + '@')}@host.invalid/r`, 'git clone https://<basicAuth>@host.invalid/r']
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
});
test('URL-encoded userinfo outside a URL is masked, its host kept', () => {
  const pw = 'Zq9' + 'Wx7ab';
  const c = '%3A';
  for (const [line, want] of [
    [`user${c}${pw}%40db.example.invalid`, '<basicAuth>%40db.example.invalid'],
    [`url=https${c}%2F%2Fuser${c}${pw}%40db.example.invalid%2Fx`, `url=https${c}%2F%2F<basicAuth>%40db.example.invalid%2Fx`],
    [`next=https%3a%2f%2fsvc%40corp.invalid%3a${pw}%2540x%40db.invalid&y=1`, 'next=https%3a%2f%2f<basicAuth>%40db.invalid&y=1'],
    // (an IPv6 host, its bracket encoded)
    [`postgresql${c}%2F%2Fuser${c}${pw}%40%5B::1%5D`, `postgresql${c}%2F%2F<basicAuth>%40%5B::1%5D`],
    [`u=user${c}${pw}%40%5bfd00::1%5d`, 'u=<basicAuth>%40%5bfd00::1%5d']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.basicAuthUrl, 1, line);
  }
  // (an encoded time, an encoded address and an encoded URL with no password stay)
  for (const line of ['at=12%3A30%3A00', 'to=a%40b.invalid', 'u=https%3A%2F%2Fhost.invalid%2Fa']) {
    assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  }
});
test('a zero-width character inside a token or a secret is removed and the token masked; one after a name or before a token\'s head is a space', () => {
  const zw = '\u200b';
  const half = 'a1B2'.repeat(4);
  for (const [line, want] of [
    [`${GHP.slice(0, 20)}${zw}${GHP.slice(20)}`, '<githubToken>'],
    [`Bearer ${half}${zw}${half}`, '<token>'],
    [`${JWT.slice(0, 10)}${zw}${JWT.slice(10)}`, '<jwt>'],
    [`${AWS.slice(0, 8)}\ufeff${AWS.slice(8)} next`, '<awsKey> next'],
    [`x${zw}${GHP}`, 'x <githubToken>'],
    [`--pass${'word'}${zw}${half}`, `--pass${'word'} <secret>`],
    [`${GHP.slice(0, 20)}\u{e0041}\u2060${GHP.slice(20)}`, '<githubToken>']
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], JSON.stringify(line));
  // (text with no token keeps its words; the invisible characters go)
  assert.deepStrictEqual(redactLines([`hel${zw}lo wor\u00adld`]).lines, ['hello world']);
});
test('every format character and every one Unicode says to show nothing for is removed from a token: the token is masked', () => {
  // (written out, not read from the code: a shorthand format control, an
  // Arabic number sign, a Mongolian variation selector, a Khmer inherent
  // vowel, an Arabic end of ayah, a Syriac abbreviation mark, an Egyptian
  // hieroglyph joiner, an Arabic pound mark, and the zero-width space)
  for (const c of ['\u{1bca0}', '\u0600', '\u180b', '\u17b4', '\u06dd', '\u070f', '\u{13430}', '\u0890', '\u200b']) {
    const line = `${GHP.slice(0, 20)}${c}${GHP.slice(20)}`;
    assert.deepStrictEqual(redactLines([line]).lines, ['<githubToken>'], JSON.stringify(line));
  }
});
test('a zero-width character inside a secret\'s name is read both ways, a space and nothing: what either reading masks is masked', () => {
  const zw = '\u200b';
  const pw = 'pass' + 'word';
  for (const [line, want, secrets] of [
    // (the name read whole assigns the value)
    [`pass${zw}word=hunter2xyz`, 'pass word=<secret>', 1],
    [`secret${zw}_key=hunter2xyz`, 'secret _key=<secret>', 1],
    [`PASS${zw}WORD="hunter2xyz"`, 'PASS WORD="<secret>"', 1],
    [`"pass${zw}word": "hunter2xyz"`, '"pass word": "<secret>"', 1],
    // (a flag's name read whole takes the next word; read as a space, the
    // word after the run is the value)
    [`--pass${zw}word hunter2xyz`, '--pass <secret> <secret>', 2],
    // (a value after its name, which read whole is a name too)
    [`--${pw}${zw}mysecret tail`, `--${pw} <secret> <secret>`, 2],
    [`--${pw}${zw}mysecret`, `--${pw} <secret>`, 1],
    // (read whole, no name: one reading)
    [`--${pw}${zw}hunter2xyz`, `--${pw} <secret>`, 1]
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], JSON.stringify(line));
    assert.strictEqual(r.counts.secret, secrets, JSON.stringify(line));
  }
  // (two places on one line, and a marker kept)
  assert.deepStrictEqual(redactLines([`##[debug]--pass${zw}word a1b2c3d4 --${pw}${zw}mysecret tail`]).lines,
    ['##[debug]--pass <secret> <secret> --' + pw + ' <secret> <secret>']);
});
test('every invisible run written as a space after a secret\'s name records its place', () => {
  const {scans} = require('../lib/rules');
  const zw = '\u200b';
  const pw = 'PASS' + 'WORD';
  for (const [line, want] of [
    [`DB_${pw}=top-secret${zw}sauce99`, `DB_${pw}=<secret> <secret>`],
    [`https://${userinfo('ci', `my-pass${zw}word99`)}@db.example.invalid/x`, '<secret>']
  ]) {
    const splits = [];
    scans.visibleText(line, splits);
    assert.strictEqual(splits.length, 1, JSON.stringify(line));
    assert.deepStrictEqual(redactLines([line]).lines, [want], JSON.stringify(line));
  }
});
test('a split name after a private key block is read both ways; on a line a block changed, it is masked from there to the end', () => {
  const zw = '\u200b';
  const body = 'MIIEowIBAAKCAQEA' + 'q'.repeat(48);
  // (the block's inner lines dropped: the line after it is still its own)
  assert.deepStrictEqual(redactLines([BEGIN, body, body, END, `--pass${zw}word hunter2xyz`]).lines,
    ['<privateKey>', '--pass <secret> <secret>']);
  // (on the block's first line, before it)
  const r = redactLines([`x --pass${zw}word v ${BEGIN}`, body, END]);
  assert.deepStrictEqual(r.lines, ['x --pass <secret>']);
  assert.strictEqual(r.counts.secret, 1);
  // (after the block, on its last line: from the block's tag)
  assert.deepStrictEqual(redactLines([`x ${BEGIN}`, body, `${END} --pass${zw}word v`]).lines, ['x  <secret>']);
});
test('a split name whose word after the run is longer than is read is masked from its place to the end', () => {
  const zw = '\u200b';
  // (65 characters after the run: the first 64 end in _, no name)
  const word = 'word' + '_abcdefghi'.repeat(5) + '_abcdefgh_x';
  const r = redactLines([`keep pass${zw}${word}=hunter2xyz`]);
  assert.deepStrictEqual(r.lines, ['keep pass <secret>']);
  assert.strictEqual(r.counts.secret, 1);
});
test('a line with more split names than are read both ways is masked from the first one to its end', () => {
  const zw = '\u200b';
  const line = 'keep ' + Array.from({length: 9}, () => `--pass${zw}word v`).join(' ');
  const r = redactLines([line]);
  assert.deepStrictEqual(r.lines, ['keep --pass <secret>']);
  assert.strictEqual(r.counts.secret, 1);
});
test('a line that held an invisible character is masked from the first word its own text, read with the character in place, masks', () => {
  const zw = '\u200b';
  const card = '4111' + '1111' + '1111' + '1111';
  const aws = 'FAKEfake0123456789' + 'FAKEfake0123456789abcd';
  for (const [line, want] of [
    [`build-0123456789abcdef${zw}${GHP}`, '<secret>'],
    [`keep card${zw}${card} tail`, 'keep  <secret>'],
    [`id${zw}${aws}`, '<secret>'],
    [`--pass${'word'}\ufeff!Zq9Wx7`, '<secret>'],
    [`x-access-token:${zw}${GHP}@github.com`, 'x-access-token:<githubToken> <secret>']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], JSON.stringify(line));
    assert.strictEqual(r.counts.secret, 1, JSON.stringify(line));
  }
});
test('a blank filler between two characters that are not spaces is kept as written; beside a space it is a space', () => {
  const f = '\u3164';
  const val = 'Vq7' + 'Lm2xr';
  const pw = 'PASS' + 'WORD';
  const after = withCheck('111123456789').slice(4);
  for (const [line, want] of [
    [`curl -u admin${f}:${val} https://h.invalid/`, `curl -u admin${f}:<secret> https://h.invalid/`],
    [`DB_${pw}=top${f}-secret-sauce99`, `DB_${pw}=<secret>`],
    [`4111 1111 1111${f} 1111  ${after}`, '4111 1111 1111   <secret>']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], JSON.stringify(line));
    assert.strictEqual(r.counts.secret, 1, JSON.stringify(line));
  }
});
test('a value assigned at a line\'s start runs to the line\'s end: an INI or .env value holding spaces is masked whole', () => {
  const pw = 'PASS' + 'WORD';
  for (const [line, want] of [
    [`${pw.toLowerCase()} = Zq9 Wx7 ab`, `${pw.toLowerCase()} = <secret>`],
    [`DB_${pw} =Zq9 Wx7 ab`, `DB_${pw} =<secret>`],
    [`DB_${pw}= Zq9 Wx7 ab`, `DB_${pw}= <secret>`],
    [`  secret = two words here`, '  secret = <secret>'],
    [`  - ${pw.toLowerCase()} = Zq9 Wx7 ab`, `  - ${pw.toLowerCase()} = <secret>`],
    [`##[debug]api_key = a b c`, '##[debug]api_key = <secret>'],
    [`DB_${pw}="Zq9 Wx7" ; note`, `DB_${pw}="<secret>" ; note`]
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.secret, 1, line);
  }
  // (mid-line, or written as a shell writes it, a value still runs to
  // whitespace)
  assert.deepStrictEqual(redactLines([`run DB_${pw}=abc next`]).lines, [`run DB_${pw}=<secret> next`]);
  assert.deepStrictEqual(redactLines([`PG${pw}=abc psql -h db`]).lines, [`PG${pw}=<secret> psql -h db`]);
  for (const line of ['pass = 10', 'pass = 10 of 12', 'auth_mode = basic only', 'secret = true']) assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  for (const line of ['tokens = 512 of 4096', 'secrets = 3 of 4']) assert.deepStrictEqual(redactLines([line]).lines, [line], line);
  assert.deepStrictEqual(redactLines(['tokens = Zq9 Wx7 ab']).lines, ['tokens = <secret>']);
});
test('a value that runs to the line\'s end, or is quoted, is masked whole when it starts with a token', () => {
  const pw = 'pass' + 'word';
  for (const [line, want] of [
    [`${pw} = ${GHP} Zq9 Wx7`, `${pw} = <githubToken> <secret>`],
    [`token: ${GHP} Zq9 Wx7`, 'token: <githubToken> <secret>'],
    [`${pw} = "${GHP} Zq9"`, `${pw} = "<githubToken> <secret>"`],
    [`run ${pw}="${GHP} Zq9" next`, `run ${pw}="<githubToken> <secret>" next`]
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
  // (a token alone, or two tags, or a shell's value to its first space: as before)
  for (const [line, want] of [
    [`${pw} = ${GHP}`, `${pw} = <githubToken>`],
    [`${pw} = ${GHP} ${AWS}`, `${pw} = <githubToken> <awsKey>`],
    [`DB_${pw.toUpperCase()}=${GHP} psql`, `DB_${pw.toUpperCase()}=<githubToken> psql`]
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
});
test('a value whose tail an earlier form masked is masked to its end, counted once', () => {
  const pw = 'pass' + 'word';
  for (const [line, want] of [
    [`{ ${pw}: ${GHP}-x second third }`, `{ ${pw}: <githubToken><secret>`],
    [`run ${pw}="${GHP}-x two" next`, `run ${pw}="<githubToken><secret>" next`]
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.secret, 1, line);
  }
});
test('a bare key body\'s short unpadded tail is masked when its END follows, and the END goes with the block', () => {
  const b64 = (n, i) => Buffer.alloc(n, i).toString('base64');
  const first = 'MIIEvQ' + b64(48, 3).slice(6);
  const end = '-----END ' + 'PRIVATE KEY-----';
  const r = redactLines([first, b64(48, 4), b64(48, 5), 'puqCMsGcw', end, 'next']);
  assert.deepStrictEqual(r.lines, ['<privateKey>', 'next']);
  assert.strictEqual(r.counts.privateKey, 1);
  // (an END right after the full lines, or after a padded tail, goes too; what follows it on its line stays)
  assert.deepStrictEqual(redactLines([first, b64(48, 4), END + ' done']).lines, ['<privateKey> done']);
  assert.deepStrictEqual(redactLines([first, b64(48, 4), 'abcd==', end]).lines, ['<privateKey>']);
  // (with no END after it, a short line that doesn't look like a tail stays, as before)
  assert.deepStrictEqual(redactLines([first, 'Done', 'next']).lines, ['<privateKey>', 'Done', 'next']);
});

test('a line that held an invisible character shows nothing the line as written masks, wherever the same text stands', () => {
  const zw = '\u200b';
  const card = '4111' + '1111' + '1111' + '1111';
  const pw = 'PASS' + 'WORD';
  for (const [line, want, secret] of [
    [`build-0123456789abcdef${zw}${GHP} tail build-0123456789abcdef${GHP}`, '<secret>', 1],
    [`${pw}=abc${zw}sk-prod deploy to sk-prod`, `${pw}=<secret>  <secret>`, 2],
    [`${pw}=abc${zw}sk-prod deploy to xsk-prodx`, `${pw}=<secret>  <secret>`, 2],
    [`<x${zw}${card}>`, '<secret>', 1],
    [`<${'a'.repeat(16)}${zw}${AWS}>`, '<secret>', 1],
    ['<Zq9Wx7abc>' + zw.repeat(20000), '<secret>', 1]
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], JSON.stringify(line.slice(0, 80)));
    assert.strictEqual(r.counts.secret, secret, JSON.stringify(line.slice(0, 80)));
  }
});

test('a line a key block changed is masked as written too, and an END an invisible character splits is not counted', () => {
  const zw = '\u200b';
  const card = '4111' + '1111' + '1111' + '1111';
  for (const [lines, want, secret] of [
    [[`x${zw}${card} ${BEGIN}`], ['<secret>'], 1],
    [[BEGIN, KEY_BODY, `${END} x${zw}${card}`], ['<privateKey>  <secret>'], 1],
    [[`{"key": "${BEGIN}${KEY_BODY}${END}", "n": "x${zw}${card}"}`], ['{"key": "<privateKey>", "n":  <secret>'], 1],
    [[BEGIN, KEY_BODY, `-----END RSA PRIV${zw}ATE KEY-----`, 'plain body line', 'x'], ['<privateKey>'], 0],
    [[`-----BEGIN RSA PRIV${zw}ATE KEY-----`, 'plain body line', END, 'after'], ['<privateKey>', 'after'], 0],
    [[BEGIN, `MII${zw}AAAA`, `plain${zw} body`, END, 'after'], ['<privateKey>', 'after'], 0],
    [[BEGIN, KEY_BODY, `x${zw}${card} ${END}`], ['<privateKey>'], 0]
  ]) {
    const r = redactLines(lines);
    assert.deepStrictEqual(r.lines, want, JSON.stringify(lines));
    assert.strictEqual(r.counts.secret, secret, JSON.stringify(lines));
    assert.strictEqual(r.counts.privateKey, 1, JSON.stringify(lines));
  }
});

test('a JWT is masked before a card, an address in numbers or a phone number could take a piece of it', () => {
  const head = 'eyJhbGciOiJIUzI1NiJ9';
  const card = '4111' + '1111' + '1111' + '1111';
  for (const line of [`tok123${head}.eyJzdWIiOiIxMjM0NTY3ODk123-456-7890.abcdefghijklmnop`, `tok123${head}.eyJ${card}abc.abcdefghijklmnop`]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, ['tok123<jwt>'], line);
    assert.strictEqual(r.counts.jwt, 1, line);
    assert.strictEqual(r.counts.phone + r.counts.card, 0, line);
  }
});

test('a blank filler between a secret\'s name and its = or : is a space, and a run kept as written keeps only its fillers', () => {
  const f = '\u3164';
  const pw = 'PASS' + 'WORD';
  const lpw = pw.toLowerCase();
  const val = 'hunter2' + 'xyz';
  for (const [line, want, secret] of [
    [`${lpw}${f}=${val}`, `${lpw} =<secret>`, 1],
    [`--${lpw}${f}=${val}`, `--${lpw} =<secret>`, 1],
    [`api_key${f}: ${val}`, 'api_key : <secret>', 1],
    [`"${lpw}"${f}: "${val}"`, `"${lpw}" : "<secret>"`, 1],
    [`DB_${pw}${f}=${val}`, `DB_${pw} =<secret>`, 1],
    [`note:\u202e${f}\u200bxyz end`, `note:${f}xyz end`, 0]
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], JSON.stringify(line));
    assert.strictEqual(r.counts.secret, secret, JSON.stringify(line));
  }
});

test('where an earlier form masked past a value\'s tag, the value is masked to its end whatever is left', () => {
  const lpw = ('PASS' + 'WORD').toLowerCase();
  for (const tail of ['\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440', '!!! ###', '<second>']) {
    const r = redactLines([`{ ${lpw}: ${GHP}-x ${tail} }`]);
    assert.deepStrictEqual(r.lines, [`{ ${lpw}: <githubToken><secret>`], tail);
    assert.strictEqual(r.counts.secret, 1, tail);
    assert.strictEqual(r.counts.githubToken, 1, tail);
  }
});

test('a word in angle brackets on a line that held an invisible character is shown as written', () => {
  for (const [line, want] of [
    ['note\u200b: status <none> ok', 'note: status <none> ok'],
    ['plain <none> ok\u200b x', 'plain <none> ok x'],
    ['a\u200bb <br> c', 'ab <br> c']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], JSON.stringify(line));
    assert.strictEqual(r.counts.secret, 0, JSON.stringify(line));
  }
});

test('after a line that held an invisible character, a line the line as written reads inside a key block shows nothing', () => {
  const zw = '\u200b';
  const pk = 'PRIVATE ' + 'KEY';
  const body = 'lQOYBGVtZXN0AQgAxyz0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ';
  const wide = 'Qk'.repeat(30);
  for (const [lines, want, keys] of [
    [[`-----END ${pk}----- -----BEGIN ${pk}----- -----END PRIV${zw}ATE KEY-----`, body, 'more text'], [`-----END ${pk}----- <privateKey>`, '<secret>', '<secret>'], 1],
    [[`-----BEGIN ${pk}-----`, 'x', `-----END ${pk}----- -----END ${pk}----- -----BEGIN ${pk}----- -----END PRIV${zw}ATE KEY-----`, body, 'more text'], [`<privateKey> -----END ${pk}----- <privateKey>`, '<secret>', '<secret>'], 2],
    [['MII' + 'A'.repeat(30) + zw + 'A'.repeat(30), 'MII' + 'b9'.repeat(28) + 'b', wide, wide], ['<privateKey>', '<secret>', '<secret>'], 1]
  ]) {
    const r = redactLines(lines);
    assert.deepStrictEqual(r.lines, want, JSON.stringify(lines));
    assert.strictEqual(r.counts.secret, 2, JSON.stringify(lines));
    assert.strictEqual(r.counts.privateKey, keys, JSON.stringify(lines));
  }
});

test('a number that starts where a JWT ends is masked whole', () => {
  const head = 'eyJhbGciOiJIUzI1NiJ9';
  const mid = 'eyJzdWIiOiIxMjM0In0';
  for (const [line, want, type] of [
    [`tok123${head}.${mid}.abcdefghijklmnop-4111 1111 1111 1111`, 'tok123<jwt>-<card>', 'card'],
    [`tok123${head}.${mid}.abcdefghijklmnop555 123 4567`, 'tok123<jwt><phone>', 'phone'],
    [`v2${head}.${mid}.c2lnbmF0dXJl-192.168.10.25`, 'v2<jwt>-<ipv4>', 'ipv4'],
    [`tok${head}.${mid}.abcdefgh-4111 1111 1111 1111`, 'tok<jwt>-<card>', 'card'],
    [`tok${head}.${mid}.abcdefgh555 123 4567`, 'tok<jwt><phone>', 'phone'],
    [`tok123${head}.${mid}.abcdefghijklmnop-${['4111', '1111', '1111', '1111'].join('\t')}`, 'tok123<jwt>-<card>', 'card'],
    [`tok123${head}.${mid}.abcdefghijklmnop-4111  1111  1111  1111`, 'tok123<jwt>-<card>', 'card'],
    [`tok123${head}.${mid}.abcdefghijklmnop-4111 - 1111 - 1111 - 1111`, 'tok123<jwt>-<card>', 'card'],
    [`tok123${head}.${mid}.abc-de-4111 1111 1111 1111`, 'tok123<jwt>-<card>', 'card'],
    [`tok123${head}.${mid}.abc-de-555 123 4567`, 'tok123<jwt>-<phone>', 'phone'],
    [`v2${head}.${mid}.c2ln-bmF0dXJl-192.168.10.25`, 'v2<jwt>-<ipv4>', 'ipv4']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 1, line);
    assert.strictEqual(r.counts[type], 1, line);
  }
});

test('digits a JWT ends in that no number takes are masked with it', () => {
  const head = 'eyJhbGciOiJIUzI1NiJ9';
  const mid = 'eyJzdWIiOiIxMjM0In0';
  for (const [line, want] of [
    [`x_${head}.${mid}.abcdefghij1234 5 files`, 'x_<jwt> 5 files'],
    [`x_${head}.${mid}.abcdefghij-12\t3 files`, 'x_<jwt>\t3 files'],
    [`x_${head}.${mid}.abcdefghij12.3 files`, 'x_<jwt>.3 files']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 1, line);
  }
});

test('a JWT whose head a token rule takes with the word before it is masked whole', () => {
  const head = 'eyJhbGciOiJIUzI1NiJ9';
  const rest = '.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIz';
  for (const [line, want, type] of [
    [`${GHP}${head}${rest}`, '<githubToken><jwt>', 'githubToken'],
    [`Basic abc123${head}${rest}`, '<token><jwt>', 'bearerToken'],
    [`key ${'xox' + 'b-'}${'a1B2'.repeat(3)}${head}${rest} end`, 'key <apiKey><jwt> end', 'apiKey'],
    [`k ${'MII' + 'A'.repeat(40)}${head}${rest}`, 'k <privateKey><jwt>', 'privateKey']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 1, line);
    assert.strictEqual(r.counts[type], 1, line);
  }
});

test('a JWT whose head a token rule takes is masked whole', () => {
  const rest = '.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlMTIz';
  for (const [line, want, type] of [
    [`${GHP}eyJhbGciOiJIUzI1NiJ9${rest}.`, '<githubToken><jwt>.', 'githubToken'],
    [`${GHP}eyJhbGciOiJIUzI1NiJ9${rest}.json`, '<githubToken><jwt>.json', 'githubToken'],
    [`${GHP}eyJhbGciOiJSUzI1NiIsImtpZCI6Ik_xYz${rest}`, '<githubToken><jwt>', 'githubToken'],
    [`${GHP}eyJhbGciOiJSUzI1NiIsImtpZCI6Ik-xYz${rest}.`, '<githubToken><jwt>.', 'githubToken'],
    [`${'Bas' + 'ic'} abc123${textB64url('{"alg":"HS256"}')}${rest}.`, '<token><jwt>.', 'bearerToken']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 1, line);
    assert.strictEqual(r.counts[type], 1, line);
  }
});

test('a JWT and a number after it are masked whole', () => {
  const jwt = [textB64url('{"alg":"HS256"}'), textB64url('{"sub":"1234"}'), textB64url('signatureABC')].join('.');
  const card = (sep) => ['4111', '1111', '1111', '1111'].join(sep);
  for (const [line, want, type] of [
    [`x_${jwt}9999\t${card('\t')}`, 'x_<jwt>\t<card>', 'card'],
    [`x_${jwt}9999  ${card('  ')}`, 'x_<jwt>  <card>', 'card'],
    [`x_${jwt}9999 - ${card(' - ')}`, 'x_<jwt> - <card>', 'card'],
    [`x_${jwt}9999.${card('.')}`, 'x_<jwt>.<card>', 'card'],
    [`x_${jwt}9999 ${card(' ')}`, 'x_<jwt><card>', 'card'],
    [`x_${jwt}9.10.20.30.47`, 'x_<jwt><ipv4>', 'ipv4'],
    [`${GHP}${jwt}9999.${card('.')}`, '<githubToken><jwt>.<card>', 'card'],
    [`${GHP}${jwt}9.10.20.30.47`, '<githubToken><jwt><ipv4>', 'ipv4'],
    [`x_${jwt}4086-4882-2020-8801-99\t5 files`, 'x_<jwt>\t5 files', null]
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.jwt, 1, line);
    if (type !== null) assert.strictEqual(r.counts[type], 1, line);
  }
});

test('URL-encoded userinfo whose password an earlier rule masked in part is masked whole', () => {
  for (const [line, type] of [
    ['u=https%3A%2F%2Fuser%3Apw-4111111111111111%40db.invalid', 'card'],
    [`u=https%3A%2F%2Fuser%3Ax-${GHP}%40db.invalid`, 'githubToken']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, ['u=https%3A%2F%2F<basicAuth>%40db.invalid'], line);
    assert.strictEqual(r.counts.basicAuthUrl, 1, line);
    assert.strictEqual(r.counts[type], 1, line);
  }
  // (a tag standing right before an encoded user, or as all of it, does not
  // keep the userinfo from being found)
  for (const [line, want] of [
    ['u=4111111111111111%3Apassword1%40db.invalid', 'u=<card><basicAuth>%40db.invalid'],
    ['u=4111111111111111user%3Apassword1%40db.invalid', 'u=<basicAuth>%40db.invalid'],
    ['u=user4111111111111111%3Apassword1%40db.invalid', 'u=<basicAuth>%40db.invalid']
  ]) {
    const r = redactLines([line]);
    assert.deepStrictEqual(r.lines, [want], line);
    assert.strictEqual(r.counts.basicAuthUrl, 1, line);
  }
});

test('a value an earlier rule takes is masked whole before the last pass reads it', () => {
  const value = 'SECRET' + 'VALUE';
  for (const [line, want] of [
    [`Cookie: a%3Ab%40c; session=${value}`, 'Cookie: <secret>'],
    ['deploy --password admin%3Ahunter2%40prod-db', 'deploy --password <secret>'],
    [['curl', '-u', `admin:pa${'%3A'}ss${'%40'}word123`, 'https://h.invalid/'].join(' '), ['curl', '-u', 'admin:<secret>', 'https://h.invalid/'].join(' ')],
    ['4111 1111 1111 1111%3Apw%40h', '<card><basicAuth>%40h'],
    ['555 123 4567%3Apw%40h', '<phone><basicAuth>%40h'],
    ['A'.repeat(19) + '/aBcDeFgHiJ0123456789%3Apw%40h', '<awsKey><basicAuth>%40h']
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
});

test('closing punctuation after a value an earlier form masked, or after a value with spaces, is masked with it', () => {
  for (const [line, want] of [
    [`{ password: ${GHP}-x ) ] }`, '{ password: <githubToken><secret>'],
    [`{ password: ${GHP}-x ) ] } <jwt>`, '{ password: <githubToken><secret>'],
    ['password = abc secret="x y);', 'password = <secret>'],
    ['password = abc);', 'password = <secret>);'],
    [`{ password: ${GHP} }`, `{ password: <githubToken> }`]
  ]) assert.deepStrictEqual(redactLines([line]).lines, [want], line);
});

test('a line that held invisible characters shows nothing past where the line as written is cut', () => {
  const zw = '\u200b';
  const r1 = redactLines([zw.repeat(480) + 'x'.repeat(600)]);
  assert.deepStrictEqual(r1.lines, ['<secret>']);
  assert.strictEqual(r1.counts.secret, 1);
  const r2 = redactLines([zw.repeat(480) + 'word '.repeat(120)]);
  assert.deepStrictEqual(r2.lines, ['word word word word  <secret>']);
  assert.strictEqual(r2.counts.secret, 1);
});
