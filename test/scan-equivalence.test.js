'use strict';
// The scans rewritten to run in linear time, each held against the plain
// form it replaced, on seeded random input: the same answers, so the
// speed-up changes nothing a user sees. (A failing case prints its input;
// the seed makes a run repeatable.)
const test = require('node:test');
const assert = require('node:assert');
const {scans} = require('../lib/rules');

// a small seeded generator (an LCG): the same cases on every run
const random = (seed) => {
  let x = seed;
  return (n) => {
    x = (Math.imul(x, 1103515245) + 12345) & 0x7fffffff;
    return x % n;
  };
};
const C = (n) => String.fromCodePoint(n);
const build = (rnd, pieces, most) => {
  let s = '';
  const k = 1 + rnd(most);
  for (let i = 0; i < k; i++) s += pieces[rnd(pieces.length)];
  return s;
};

// (the card scan's one change: it reads the Luhn sum kept by luhnAppend
// after each whole group, where it read luhn() on the groups joined; this
// holds the two equal at every such point)
test('a Luhn sum kept as digits are appended matches the sum of the digits joined', () => {
  const rnd = random(1);
  for (let t = 0; t < 20000; t++) {
    const sums = new Int32Array(2);
    let digits = '';
    const groups = 1 + rnd(6);
    for (let g = 0; g < groups; g++) {
      let d = '';
      for (let i = 1 + rnd(8); i > 0; i--) d += String(rnd(10));
      scans.luhnAppend(sums, d);
      digits += d;
      assert.strictEqual(sums[0] % 10 === 0, scans.luhn(digits), digits);
    }
  }
});

test('the URL credentials scan matches the regex it replaced', () => {
  const RE = /:\/{2}(?:[^/:\s]{0,1024}:(?!\d{1,5}(?:[/?#]|$))[^\s]{1,1024}|[^/:@\s]{16,1024})@/g;
  const rnd = random(3);
  const pieces = ['a', 'b', '1', '2', ':', '/', '@', ' ', '://', '?', '#', 'x'.repeat(20), C(9), C(0xe9), '8080/'];
  const check = (s) => {
    let n = 0;
    const want = s.replace(RE, () => {
      n++;
      return '://<basicAuth>@';
    });
    const got = scans.maskUrlAuth(s, '://<basicAuth>@');
    assert.strictEqual(got.text, want, JSON.stringify(s));
    assert.strictEqual(got.n, n, JSON.stringify(s));
  };
  for (let t = 0; t < 30000; t++) check(build(rnd, pieces, 14));
  // the 1024-character bounds, on both sides
  for (const u of [1023, 1024, 1025]) {
    for (const w of [1023, 1024, 1025]) check(`://${'u'.repeat(u)}:${'p'.repeat(w)}@h`);
    check(`://${'u'.repeat(u)}@h`);
  }
});

test('the token checks on a tail match the $-anchored patterns they replaced', () => {
  const MID = /[A-Za-z0-9_-]{16}$/;
  const TAIL = /(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|v1\.[0-9a-f]{40}|(?<![0-9a-f])[0-9a-f]{40})$/;
  const rnd = random(4);
  const pieces = ['a', 'f', '0', '9', 'Z', 'g', '_', '-', '.', ' ', 'AKIA', 'ASIA', 'AIza', 'npm_', 'v1.', 'abcdef0123', 'ABCDEFGH12', 'x'];
  for (let t = 0; t < 50000; t++) {
    const s = build(rnd, pieces, 30).slice(-64);
    assert.strictEqual(scans.midToken(s), MID.test(s), JSON.stringify(s));
    assert.strictEqual(scans.tokenTail(s), TAIL.test(s), JSON.stringify(s));
  }
});

test('the invisible-character pass answers as its plain form did', () => {
  // (the plain form: the text so far rebuilt per run, and what follows a
  // run read from the next 48 characters with their runs taken out)
  const MID = /[A-Za-z0-9_-]{16}$/;
  const TAIL = /(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|v1\.[0-9a-f]{40}|(?<![0-9a-f])[0-9a-f]{40})$/;
  const {ZERO_WIDTH, FILLER, GAP_WORD, TOKEN_HEAD, nameEnds} = scans;
  const plain = (line) => {
    const runs = new RegExp(ZERO_WIDTH.source, 'gu');
    const any = new RegExp(ZERO_WIDTH.source, 'gu');
    if (!new RegExp(ZERO_WIDTH.source, 'u').test(line)) return line;
    let out = '';
    let pos = 0;
    for (const m of line.matchAll(runs)) {
      out += line.slice(pos, m.index);
      pos = m.index + m[0].length;
      const ahead = line.slice(pos, pos + 48).replace(any, '').slice(0, 24);
      const tail = out.slice(-64);
      const lastChar = tail[tail.length - 1] || '';
      const inWord = GAP_WORD.test(lastChar) && GAP_WORD.test(ahead[0] || '');
      const glued = GAP_WORD.test(lastChar) && ((TOKEN_HEAD.test(ahead) && !MID.test(tail)) || (inWord && TAIL.test(tail)));
      if ((FILLER.test(m[0]) && !inWord) || glued || (inWord && nameEnds(tail))) out += ' ';
    }
    return out + line.slice(pos);
  };
  const rnd = random(5);
  const pieces = ['a', 'Z', '9', ' ', '-', '_', 'ghp_', 'eyJ', 'AKIA', 'password', 'Bearer ', '=', ':', 'abcdef0123456789',
    C(0x200b), C(0x200b) + C(0x2060), C(0x3164), C(0xe0041), C(0xad), C(0xfeff), 'x'.repeat(30), C(0x200b).repeat(30), C(0xe0041).repeat(20)];
  for (let t = 0; t < 30000; t++) {
    const s = build(rnd, pieces, 25);
    assert.strictEqual(scans.visibleText(s), plain(s), JSON.stringify(s));
  }
});
