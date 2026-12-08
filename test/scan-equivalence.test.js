'use strict';
// The scans rewritten to run in linear time, each held against the plain
// form it replaced, on seeded random input: the same answers, so the
// speed-up changes nothing a user sees. (A failing case prints its input;
// the seed makes a run repeatable.)
const test = require('node:test');
const assert = require('node:assert');
const {scans, NAME_END} = require('../lib/rules');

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

test('the URL-encoded userinfo scan matches the regex it replaced, an encoded [ taken as a host', () => {
  const RE = /(?:(?<=%2F%2F)|(?<![A-Za-z0-9._~%+-]))(?:[A-Za-z0-9._~+-]|%(?!3A)[0-9A-F]{2}){0,256}%3A(?!%2F%2F)(?:[^\s%&"'<>]|%[0-9A-F]{2}){1,1024}%40(?=[A-Za-z0-9]|%5B)/gi;
  const TAG = '<basicAuth>%40';
  const check = (s) => {
    let n = 0;
    const want = s.replace(RE, () => {
      n++;
      return TAG;
    });
    const got = scans.maskUrlEncodedAuth(s, TAG);
    assert.strictEqual(got.text, want, JSON.stringify(s));
    assert.strictEqual(got.n, n, JSON.stringify(s));
  };
  const rnd = random(7);
  const pieces = ['a', 'Z', '9', '.', '-', '=', '&', ' ', '"', '%', '%3A', '%3a', '%2F%2F', '%2f%2F', '%40', '%4', '%41', '%zz', '%%',
    'https', '%5B', '%5b', '::1', 'x'.repeat(30), '%41'.repeat(20), C(0xe9), C(9)];
  for (let t = 0; t < 30000; t++) check(build(rnd, pieces, 16));
  // the 256- and 1024-unit bounds, on both sides, in characters and in %XX
  for (const u of [255, 256, 257]) {
    check(`=${'u'.repeat(u)}%3Apw%40host`);
    check(`=${'%41'.repeat(u)}%3Apw%40host`);
  }
  for (const w of [1023, 1024, 1025]) {
    check(`=u%3A${'p'.repeat(w)}%40host`);
    check(`=u%3A${'%41'.repeat(w)}%40host`);
    check(`=u%3A${'p'.repeat(w - 4)}%40a%40host`);
  }
});
test('the invisible-character pass answers as its plain form did', () => {
  // (the plain form: the text so far rebuilt per run, and what follows a
  // run read from the next 48 characters with their runs taken out)
  const MID = /[A-Za-z0-9_-]{16}$/;
  const TAIL = /(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|v1\.[0-9a-f]{40}|(?<![0-9a-f])[0-9a-f]{40})$/;
  // (written out, not read from the code, so a change there is held here)
  const ZERO_WIDTH = /[\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]+/gu;
  const FILLER = /[\u115f\u1160\u2800\u3164\uffa0]/u;
  const GAP_WORD = /[0-9A-Za-z_+/]/;
  const TOKEN_HEAD = /^(?:gh[oprsu]_|github_pat_|glpat-|xox[baprs]-|[sr]k_(?:live|test)_|sk-|AIza|npm_|hf_|do[opr]_v1_|AKIA|ASIA|eyJ|MII|MIG|MHc|b3BlbnNzaC1rZXktdjE|v1\.|(?:[Bb]earer|BEARER|[Bb]asic|BASIC)\s)/;
  const nameEnds = (tail) => /pass|pwd|auth|secret|token|key|credential|bearer|basic/i.test(tail) && NAME_END.test(tail);
  const plain = (line, splits = []) => {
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
      // (a run after a name: its place recorded; a word after it over 64
      // characters, read whole from the rest with its runs out, marks the line)
      const word = /^[A-Za-z0-9_-]*/.exec(line.slice(pos).replace(any, ''))[0];
      if (inWord && nameEnds(tail)) {
        splits.push(out.length);
        if (word.length > 64) splits.long = true;
      }
      if (glued || (inWord && nameEnds(tail))) out += ' ';
      else if (FILLER.test(m[0]) && !inWord) {
        const beforeValue = /^[=:]/.test(ahead) && nameEnds(tail.replace(/["']$/, ''));
        out += /\S/.test(lastChar) && /\S/.test(ahead[0] || '') && !beforeValue ? m[0].replace(/[^\u115f\u1160\u2800\u3164\uffa0]/gu, '') : ' ';
      }
    }
    return out + line.slice(pos);
  };
  const rnd = random(5);
  const pieces = ['a', 'Z', '9', ' ', '-', '_', 'ghp_', 'eyJ', 'AKIA', 'password', 'pass', 'word', 'secret', '_key', 'mysecret', '--', '_abcdefghij'.repeat(7), 'Bearer ', '=', ':', 'abcdef0123456789',
    C(0x200b), C(0x200b) + C(0x2060), C(0x3164), C(0xe0041), C(0xad), C(0xfeff), 'x'.repeat(30), C(0x200b).repeat(30), C(0xe0041).repeat(20), '"', C(0x202e) + C(0x3164)];
  for (let t = 0; t < 30000; t++) {
    const s = build(rnd, pieces, 25);
    const got = [];
    const want = [];
    assert.strictEqual(scans.visibleText(s, got), plain(s, want), JSON.stringify(s));
    assert.strictEqual(got.join(), want.join(), JSON.stringify(s));
    assert.strictEqual(got.long === true, want.long === true, JSON.stringify(s));
  }
});

// (placing a reading's pieces on a line searched with indexOf, and from the
// end with lastIndexOf; findFrom replaced both, on the line and on the line
// reversed)
test('the placing search answers as indexOf and, on the reversed line, as lastIndexOf', () => {
  const rnd = random(11);
  const pieces = ['a', 'aa', 'ab', 'b', 'ba', 'c', '=', ' ', C(0x1f600), ''];
  for (let t = 0; t < 30000; t++) {
    const text = build(rnd, pieces, 24);
    const piece = build(rnd, pieces, 4);
    const from = rnd(text.length + 2);
    assert.strictEqual(scans.findFrom(text, piece, from), from > text.length ? -1 : text.indexOf(piece, from), JSON.stringify([text, piece, from]));
    const before = rnd(text.length + 1);
    if (before - piece.length < 0) continue;
    const r = scans.findFrom(scans.reversed(text), scans.reversed(piece), text.length - before);
    assert.strictEqual(r < 0 ? -1 : text.length - r - piece.length, text.lastIndexOf(piece, before - piece.length), JSON.stringify([text, piece, before]));
  }
});

// (the header pattern: no \s* after an alternative that ends in \s+; the
// pattern it replaced is the same one with its first group as it was)
test('the header pattern matches the one it replaced', () => {
  const NEW_HEAD = '((?:^|\\s)[<>]\\s+|(?:^|\\\\?["\'])\\s*|(?:^|\\s)(?:-H|--header)\\s+(?:["\']\\s*)?|[\\s{,])';
  const OLD_HEAD = '((?:(?:^|\\s)[<>]\\s+|^|\\\\?["\']|(?:^|\\s)(?:-H|--header)\\s+["\']?)\\s*|[\\s{,])';
  assert.ok(scans.HEADER.source.startsWith(NEW_HEAD), scans.HEADER.source.slice(0, 120));
  const OLD = new RegExp(OLD_HEAD + scans.HEADER.source.slice(NEW_HEAD.length), 'gi');
  const NEW = new RegExp(scans.HEADER.source, 'gi');
  const rnd = random(13);
  const pieces = [' ', '  ', '\t', '>', '<', '-H', '--header', '"', "'", '\\', ':', ' : ', 'X-Api-Key', 'Authorization', 'cookie', 'x', '{', ',', '-'];
  for (let t = 0; t < 30000; t++) {
    const s = build(rnd, pieces, 12);
    assert.strictEqual(s.replace(NEW, '[$1|$2|$3|$4]'), s.replace(OLD, '[$1|$2|$3|$4]'), JSON.stringify(s));
  }
});

// (placed: where each piece of a reading can stand on the bare line, from as
// early to as late as it can. A middle piece that stands in two places is
// sure of neither and may be in either, and the span between them is not
// counted as placed)
test('a piece that can stand in two places is placed as both, sure of neither', () => {
  const r = scans.placed('ab x ab x ab', ['ab', ' x ', 'ab']);
  assert.deepStrictEqual([...r.sure], [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0]);
  assert.deepStrictEqual([...r.may], [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]);
});

// (the trailing spaces and the trailing closing punctuation of a value, read
// back from its end, against the end-anchored patterns they replaced)
test('the trailing runs read from the end match the patterns they replaced', () => {
  const rnd = random(17);
  const pieces = [' ', '  ', '\t', '\n', '\u00a0', '\u2028', '\ufeff', ')', '"', "'", ']', '}', ',', ';', 'x', '9', '<secret>'];
  for (let t = 0; t < 30000; t++) {
    const s = build(rnd, pieces, 10);
    assert.strictEqual(scans.trailingSpace(s), /\s*$/.exec(s)[0], JSON.stringify(s));
    assert.strictEqual(scans.trailingRun(s, /["')\]},;]/), (/["')\]},;]+$/.exec(s) || [''])[0], JSON.stringify(s));
    assert.strictEqual(scans.trailingRun(s, /[)\]},;]/), (/[)\]},;]+$/.exec(s) || [''])[0], JSON.stringify(s));
  }
});

test("a quoted name's value end matches the one it replaced", () => {
  const chars = ['a', '1', ' ', '\t', ')', ']', '}', ',', ';', '"', '\u00a0', '\u3000', '\ufeff', '\u2028', '\r'];
  let seed = 11;
  const next = (k) => {
    seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
    return (seed >>> 16) % k;
  };
  for (let t = 0; t < 5000; t++) {
    let line = '';
    for (let i = next(30); i > 0; i--) line += chars[next(chars.length)];
    const end = scans.valueEnds(line);
    for (let from = 0; from <= line.length; from++) {
      const old = line.trimEnd().length - scans.trailingRun(line.slice(from).trimEnd(), /[)\]},;]/).length;
      assert.strictEqual(end(from), old, JSON.stringify([line, from]));
    }
  }
});
