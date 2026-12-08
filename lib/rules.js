'use strict';
// Masks secrets and personal data in text lines before any of them can reach a
// result. A pure function of its input: no disk, no network, no state.
//
// Starts from countinghouse's examples/log-triage pii-redact (its e-mail masker
// and its bearer, card, IPv4 and phone patterns, unchanged in what they match)
// and adds the secrets a CI log carries: GitHub tokens, AWS access key ids,
// private key blocks, JWTs and credentials in URLs.
//
// Order is load-bearing, as in the example: secrets first, so the e-mail and
// digit patterns never see inside one (a URL password "pw@example.com" must be
// masked as a credential, not half-masked as an address); card before phone.
// A match is replaced whole by its tag, so no prefix or length leaks.
//
// Each pattern is written to run in linear time on hostile input: lengths
// are bounded where a pattern could otherwise scan to the end of the line
// from many starts, a run at a text's end is read back from its end, a JWT
// is found with a single forward scan, and so is a private key block (PGP's
// "PRIVATE KEY BLOCK" included), never [\s\S]*?.

const TYPES = ['bearerToken', 'githubToken', 'awsKey', 'apiKey', 'secret', 'privateKey', 'jwt', 'basicAuthUrl', 'email', 'ipv4', 'card', 'phone'];

const EMAIL = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}';

// The example's e-mail masker: its lookbehind lets a match start only at the
// beginning of a run of local-part characters (linear on a long run with no
// @); a sticky copy without the lookbehind takes a match starting exactly
// where the previous one ended (a@b.com_c@d.org).
// Not right after '://': a URL's user part (ssh://git@github.com) is no address.
const EMAIL_SEARCH = new RegExp(`(?<![A-Za-z0-9._%+-])(?<!:\\/\\/)${EMAIL}`, 'g');
const EMAIL_RESUME = new RegExp(EMAIL, 'y');

function maskEmails(line, tag) {
  const search = EMAIL_SEARCH;
  const resume = EMAIL_RESUME;
  let out = '';
  let n = 0;
  let pos = 0;
  for (;;) {
    resume.lastIndex = pos;
    let m = resume.exec(line);
    if (m === null) {
      search.lastIndex = pos;
      m = search.exec(line);
      if (m === null) break;
    }
    out += line.slice(pos, m.index) + tag;
    pos = m.index + m[0].length;
    n++;
  }
  return {text: out + line.slice(pos), n};
}

// A JWT, eyJ<10+>.<10+>.<10+> over [A-Za-z0-9_-], found in one linear pass:
// the end of every run of segment characters is computed once, so each "eyJ"
// start is checked in constant time (a regex rescans the run from every start).
// A JWT glued to the word before it (tokeneyJ…, x_eyJ…) is one too: masked
// by a second pass after the forms that take the word before it with it,
// and before a card, an address in numbers or a phone number. Where such a
// form took the JWT's first segment with the word (ghp_…eyJ…), the second
// pass masks what follows its tag. Where its last segment ends in digits a
// number may start with, it is read both ways, masked short of them and
// whole, and what either masks is masked.
const SEGMENT = /[A-Za-z0-9_-]/;
const WORD = /[A-Za-z0-9_]/;
const NUMBER_PART = /[0-9-]/;
// (one of the rules' own tags, ending where the text ends)
const TAG_BEFORE = /<(?:apiKey|awsKey|basicAuth|card|email|githubToken|ipv4|jwt|phone|privateKey|secret|token)>$/;
// (a card's, an address's or a phone number's separator, then a digit)
const NUMBER_GO_ON = /^[ \t.][ \t.-]{0,2}[0-9]/;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const PHONE = /(?:\+\d{1,3}[-. ]?)?(?:\(\d{3}\)|\d{3})[-. ]\d{3}[-. ]\d{4}\b/g;
// (both readings: what either masks is masked)
// (a cut JWT's digits and the number characters after them are read twice
// by the number rules: cut, then whole. Linear: the number characters
// after one JWT end before the next one starts, so each is read twice)
const NUMBER_CHAR = /[0-9 \t.()+-]/;
const JWT_KIND = 1;
const KIND_TAG = ['', '<jwt>', '<card>', '<ipv4>', '<phone>'];
const KIND_TYPE = ['', 'jwt', 'card', 'ipv4', 'phone'];
// (per character of text, the kind of number that masks it, read as the
// number rules read it after the JWT's tag; with jwtDigits, the digits at
// the start no number takes go with the JWT, as maskJwtDigits does)
function numberKinds(text, jwtDigits) {
  const kinds = new Uint8Array(text.length);
  // (each rule reads the text as the rules before it left it: what they
  // masked, a character no rule matches; written once per rule)
  let w = text;
  const mark = (spans, kind) => {
    if (spans.length === 0) return;
    let next = '';
    let pos = 0;
    for (const [from, to] of spans) {
      for (let i = from; i < to; i++) kinds[i] = kind;
      next += w.slice(pos, from) + '\0'.repeat(to - from);
      pos = to;
    }
    w = next + w.slice(pos);
  };
  const cards = [];
  maskCards(w, '', {spans: cards});
  mark(cards, 2);
  for (const [re, kind] of [[IPV4, 3], [PHONE, 4]]) mark([...w.matchAll(re)].map((m) => [m.index, m.index + m[0].length]), kind);
  if (jwtDigits) {
    const m = /^[0-9-]*[0-9]/.exec(w);
    if (m !== null) mark([[0, m[0].length]], JWT_KIND);
  }
  return kinds;
}
// (null: the cut reading masks all the whole one does; {whole}: the whole
// reading masks all the cut one does; else each character's kind in either)
function bothReadings(line, cut, end) {
  let to = end;
  while (to < line.length && NUMBER_CHAR.test(line[to])) to++;
  const context = to < line.length ? 1 : 0;
  const a = numberKinds(line.slice(cut, to + context), true);
  const b = numberKinds(line.slice(end, to + context), false);
  let aInB = true;
  let bInA = true;
  const kind = new Uint8Array(to - cut);
  for (let i = cut; i < to; i++) {
    const ka = a[i - cut];
    const kb = i < end ? JWT_KIND : b[i - end];
    if (ka !== 0 && kb === 0) aInB = false;
    // (a '-' the cut reading leaves before its number is the separator either
    // reading shows: the whole one masking it is no more masked)
    if (kb !== 0 && ka === 0 && !(i < end && line[i] === '-')) bInA = false;
    kind[i - cut] = i < end ? JWT_KIND : (ka || kb);
  }
  if (bInA) return null;
  if (aInB) return {whole: true};
  return {kind, to};
}
const maskJwts = (line, tag) => jwtPass(line, tag, true);
const maskGluedJwts = (line, tag) => jwtPass(line, tag, false);
// (after the number rules: the digits and dashes a glued JWT was masked short
// of, where no number took them, go with it, counted once with the JWT)
const JWT_DIGITS = /<jwt>[0-9-]*[0-9]/g;
const maskJwtDigits = (line) => ({text: line.includes('<jwt>') ? line.replace(JWT_DIGITS, '<jwt>') : line, n: 0});
function jwtPass(line, tag, skipGlued) {
  if (!line.includes('eyJ')) return {text: line, n: 0};
  const runEnd = new Int32Array(line.length + 1);
  runEnd[line.length] = line.length;
  for (let i = line.length - 1; i >= 0; i--) runEnd[i] = SEGMENT.test(line[i]) ? runEnd[i + 1] : i;
  const segment = (from) => (from < line.length ? runEnd[from] : from);
  // (the start of the digits and dashes that end at each place)
  let numStart = null;
  let runStart = null;
  if (!skipGlued) {
    numStart = new Int32Array(line.length + 1);
    for (let i = 1; i <= line.length; i++) numStart[i] = NUMBER_PART.test(line[i - 1]) ? numStart[i - 1] : i;
    // (the start of the segment characters that end at each place)
    runStart = new Int32Array(line.length + 1);
    for (let i = 1; i <= line.length; i++) runStart[i] = SEGMENT.test(line[i - 1]) ? runStart[i - 1] : i;
  }
  let out = '';
  let n = 0;
  let pos = 0;
  const more = {jwt: 0, card: 0, ipv4: 0, phone: 0};
  for (let p = line.indexOf('eyJ'); p !== -1; p = line.indexOf('eyJ', p + 1)) {
    if (p < pos || (skipGlued && p > 0 && WORD.test(line[p - 1]))) continue;
    // The regex's segments are greedy, so each ends where its run ends.
    const e1 = segment(p);
    if (e1 - p < 13 || line[e1] !== '.') continue;
    const e2 = segment(e1 + 1);
    if (e2 - e1 - 1 < 10) continue;
    // (second pass: a JWT whose header a rule before took with the word
    // before it -- <githubToken>.eyJ….… -- its payload and signature, from
    // the rest of its header after the tag)
    const head = (!skipGlued && p > pos && line[p - 1] === '.') ? Math.max(pos, runStart[p - 1]) : -1;
    const afterTag = head !== -1 && TAG_BEFORE.test(line.slice(Math.max(pos, head - 15), head));
    let start = p;
    let last = e1 + 1;
    let end = e2;
    const e3 = line[e2] === '.' ? segment(e2 + 1) : e2;
    if (e3 - e2 - 1 >= 10) {
      last = e2 + 1;
      end = e3;
    } else if (afterTag) start = head;
    else continue;
    if (numStart !== null && /[0-9]/.test(line[end - 1]) && NUMBER_GO_ON.test(line.slice(end, end + 4))) {
      const cut = Math.max(numStart[end], last);
      const both = cut < end ? bothReadings(line, cut, end) : null;
      if (both === null) end = cut;
      else if (both.whole !== true) {
        out += line.slice(pos, start) + tag;
        n++;
        const kind = both.kind;
        let i = 0;
        while (i < kind.length && kind[i] === JWT_KIND) i++;
        while (i < kind.length) {
          if (kind[i] === 0) {
            out += line[cut + i];
            i++;
            continue;
          }
          let j = i;
          while (j < kind.length && kind[j] === kind[i]) j++;
          out += KIND_TAG[kind[i]];
          more[KIND_TYPE[kind[i]]]++;
          i = j;
        }
        pos = both.to;
        continue;
      }
    }
    out += line.slice(pos, start) + tag;
    pos = end;
    n++;
  }
  return {text: out + line.slice(pos), n, more};
}

// (digits only: both callers pass the digits they joined, so no replace per
// candidate -- it was most of a long row of numbers' cost)
function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

// A card number is 13-19 digits that pass the Luhn check. An epoch
// millisecond is 13 digits from 1 (2001 to 2033), written unbroken, and about
// 1 in 10 passes the check: such a group is a time, never part of a card (no
// card network issues 13 digits from 1), so a logger's record keeps its
// millisecond time and stays JSON -- but for the 13 of a 19-digit UnionPay
// card written 6-13 with one space or one dash (its 6 from 62, or from 81:
// privacy first, a pid from 81 before a Luhn-valid time is masked too, with
// any separator; another stretch a wider separator joins holding a time is
// never a card). A digit run may hold more than one thing
// (a time, then a card in groups; a phone or another card after a card), so
// it is read group by group: every run of whole groups joined by one space or
// one dash, holding 13 to 19 digits, that passes the check is a candidate,
// and every group of any candidate is masked, candidates that overlap as one
// tag -- a chance Luhn-valid run beside a real card never leaves the card's
// other groups in view. Bounded: at most 19 digits are joined from any group,
// so a run is read in time linear in its groups.
// (one parse per run, started only where a run starts: linear in the line,
// however long a run of digits is)
const isTime = (digits) => digits.length === 13 && digits[0] === '1';
// A card is also written with its groups joined by a dot, a tab or a doubled
// separator (4111.1111.1111.1111, 4111  1111 ..., 4111 - 1111 ...): a stretch
// of groups joined by one and the same such separator is a candidate when
// whole -- 13-19 digits, the Luhn check, no group of it a time, and, joined
// by a dot, three groups or more, so a decimal is never one; UnionPay's 6-13
// shape (6 digits from 62 or 81, 19 in all) is one however it is joined,
// time or not, privacy first as above -- never a part of it,
// so a long row of decimals, versions or two-spaced numbers is no card, nor a
// card that another number joins by that same separator. A short row joined so, its digits adding up to 13-19, passes the
// check about one time in ten: masked as a card, the safe way. Both kinds of
// candidate are read over the same groups, and every group of any of them is
// masked, candidates that share a group one tag: a stretch beside a card
// never leaves the card's other groups in view. One pass, linear in the run.
const WIDE_RUN = /(?<!\w)\d+(?:[ \t.-]{1,3}\d+)*(?!\w)/g;
const isWide = (sep) => sep.length > 1 || sep === '.' || sep === '\t';
// (a 6-digit UnionPay head before a 13-digit group starting with 1: a card, not a time)
const unionPayAt = (groups, i, j, length) => j === i + 1 && groups[i].digits.length === 6 && /^(?:62|81)/.test(groups[i].digits) && length === 19;
// (the Luhn sum kept as digits are appended, in O(1) each: s0 is the check's
// sum, the last digit undoubled; s1 the same digits doubled the other way.
// A digit appended takes the undoubled place, and every earlier digit
// changes place, so the two swap -- no string is joined and nothing is read
// twice, so a long row of numbers costs what its digits do)
const DOUBLED = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];
// sums: [s0, s1], changed in place; the digits appended -> nothing
function luhnAppend(sums, digits) {
  for (let k = 0; k < digits.length; k++) {
    const d = digits.charCodeAt(k) - 48;
    const was = sums[0];
    sums[0] = d + sums[1];
    sums[1] = DOUBLED[d] + was;
  }
}
function maskCards(line, tag, opts) {
  // (opts.spans, when given, receives each masked stretch as [from, to])
  const spans = opts != null && opts.spans != null ? opts.spans : null;
  let n = 0;
  const text = line.replace(WIDE_RUN, (run, offset) => {
    if (run.replace(/\D/g, '').length < 13) return run;
    // (each group, and the separator after it)
    const groups = [...run.matchAll(/(\d+)([ \t.-]{1,3})?/g)].map((m) => ({at: m.index, end: m.index + m[1].length, digits: m[1], sep: m[2] === undefined ? null : m[2]}));
    // reach[i]: the last group of the longest candidate that starts at group i
    const reach = new Int32Array(groups.length).fill(-1);
    const sums = new Int32Array(2);
    // groups joined by one space or one dash: any run of them, read from each group
    for (let i = 0; i < groups.length; i++) {
      let length = 0;
      sums[0] = sums[1] = 0;
      for (let j = i; j < groups.length; j++) {
        const g = groups[j].digits;
        length += g.length;
        if (length > 19 || (isTime(g) && !unionPayAt(groups, i, j, length))) break;
        luhnAppend(sums, g);
        if (length >= 13 && sums[0] % 10 === 0) reach[i] = j;
        if (groups[j].sep == null || isWide(groups[j].sep)) break;
      }
    }
    // a stretch joined by one and the same wide separator, whole
    for (let i = 0; i < groups.length - 1;) {
      const sep = groups[i].sep;
      let j = i;
      while (j + 1 < groups.length && groups[j].sep === sep) j++;
      if (sep != null && isWide(sep) && j > i) {
        let digits = '';
        let time = false;
        for (let k = i; k <= j && digits.length <= 19; k++) { digits += groups[k].digits; if (isTime(groups[k].digits)) time = true; }
        const unionPay = unionPayAt(groups, i, j, digits.length);
        if (digits.length >= 13 && digits.length <= 19 && luhn(digits) && (unionPay || (!time && (sep !== '.' || j - i >= 2)))) reach[i] = Math.max(reach[i], j);
      }
      i = j > i ? j : i + 1;
    }
    // (every group of any candidate masked: candidates that share a group are one tag)
    let out = '';
    let pos = 0;
    for (let i = 0; i < groups.length; i++) {
      if (reach[i] < 0) continue;
      let end = reach[i];
      for (let k = i + 1; k <= end; k++) if (reach[k] > end) end = reach[k];
      n++;
      if (spans !== null) spans.push([offset + groups[i].at, offset + groups[end].end]);
      out += run.slice(pos, groups[i].at) + tag;
      pos = groups[end].end;
      i = end;
    }
    return out + run.slice(pos);
  });
  return {text, n};
}

// Assigned secrets. A name is word parts joined by _ or - with one part (or
// api_key) naming a secret: DB_PASSWORD, SECRET_KEY, client_secret, api-key;
// max_tokens is not one. "name = value" counts anywhere; "name: value" only as
// a key, at the start of a line or quoted, so the error text "Unexpected
// token: )" stays. A value an earlier rule tagged (<…>) is left alone.
// Bounded (at most 8 parts of 64 on each side) so a long run of joined parts
// costs a fixed amount per start.
// (the reviewer's high, 3) A strong word may be glued to what is before it
// (PGPASSWORD, ACCESSTOKEN, accessToken, clientSecret). A weak one is a part
// of its own after another part (MYSQL_PWD, DB_PASS, npmrc's _auth): pwd
// alone is the shell's working directory (PWD=/home/...). pass and auth may
// also stand alone, but not with a value of digits only (pass=10 is a test
// tally). A leading _ is npmrc's (:_password=, :_auth=, :_authToken=).
// (A-redact-2: passphrase, authorization, and the keys named for what they
// do: signing, access, encryption, master, account -- Azure's AccountKey)
const STRONG = '(?:password|passwd|passphrase|secret|token|api[_-]?key|credentials?|(?:private|signing|access|encryption|master|account)[_-]?key)';
const WEAK = '(?:pass|pwd|auth)';
const PART = '(?:[A-Za-z0-9]{1,64}[_-])';
// (tokens, secrets and authorization only as a whole name, not after a -
// or _ and with no suffix: max-tokens, tokens_used, authorization_endpoint
// and --authorization-mode are settings -- the medium on A-redact-2)
const SECRET_NAME = `(?:(?:_?${PART}{0,8}[A-Za-z0-9]{0,32}${STRONG}|_?${PART}{1,8}${WEAK}|_?(?:pass|auth))(?:[_-][A-Za-z0-9]{1,64}){0,8}|(?<![-_])(?:tokens|secrets|authorization)(?![A-Za-z0-9_-]))`;
// (a weak word followed by a setting's word is no secret: pass_count,
// auth_mode, auth_type; AUTH_KEY and PASS_PHRASE are secrets. A name that
// fails this is left, so the list is of settings, never of secrets: fail
// closed for anything not on it)
const WEAK_SETTING = /(?:^|[_-])(?:pass|pwd|auth)[_-](?:count|mode|type|method|status|state|rate|level|url|uri|host|port|name|file|path|dir|id|enabled|required|provider|scheme|timeout|retries|attempts)$/i;
const STANDALONE = /^_?(?:pass|auth|tokens|secrets)$/i;
// (a weak word with a suffix -- pass_num, auth_disabled -- holding digits
// or a boolean is a tally or a switch)
const WEAK_SUFFIXED = /(?:^|[_-])(?:pass|pwd|auth)[_-][A-Za-z0-9_-]+$/i;
// (only a boolean or a short number: a tally, a retry count, a port; a
// longer number may be a PIN or a token)
const PLAIN_SETTING = /^(?:\d{1,4}|true|false|yes|no|on|off)$/i;
// (a name that holds a strong word, or ends in a secret's word, is never
// skipped: AUTH_TOKEN, PASS_CODE, auth-pin, pass_phrase -- the reviewer's
// re-probe of 6342ebc)
const STRONG_IN_NAME = new RegExp(STRONG, 'i');
const SECRET_END = /(?:key|code|pin|phrase|token|secret|password|passwd|pwd)$/i;
const MIDLINE_NAME = `(?:_?[A-Za-z0-9]{0,32}(?:password|passwd|passphrase)|_?${PART}{1,8}[A-Za-z0-9]{0,32}${STRONG}|_?[A-Za-z0-9]{1,32}(?:token|secret|api[_-]?key|credentials?))(?:[_-][A-Za-z0-9]{1,64}){0,8}`;
// Values (the reviewer's high, 2, and its medium, 4-5): a quoted one whole,
// escapes inside it included; one whose quote never closes, to the line's
// end; an unquoted one to whitespace, or, as a key's value at the line's
// start (YAML), to the line's end: stopping at , ; or a quote would leave the
// rest of the value in view while the count says masked.
// (bounded by the line itself, which is at most IN_MAX once omitted: a
// value longer than any fixed bound is never half-masked; linear)
// (the pre-work high on pack 1, R1) A value inside escaped JSON or a quoted
// argument written into a string -- \"value\", \'value\' -- is quoted by its
// escaped quotes, tried first: to the next escaped quote whose backslash is
// itself unescaped (\\\" inside is the inner string's own quote), and only
// where a value can end there (a space, , ; ) ] } a quote, the line's end);
// otherwise, or never closed, to the line's end. Never its first word
// alone, never a head with the rest in view (the medium on R1, 1 and 4).
const ESCAPED_QUOTED = String.raw`\\"(?:(?!(?<!\\)\\")[^\n])*(?<!\\)\\"(?=[\s,;)\]}"']|$)|\\'(?:(?!(?<!\\)\\')[^\n])*(?<!\\)\\'(?=[\s,;)\]}"']|$)|\\["'][^\n]*`;
const PLAIN_QUOTED = `"(?:[^"\\\\\\n]|\\\\.)*"|'(?:[^'\\\\\\n]|\\\\.)*'|["'][^\\n]*`;
const QUOTED = `${ESCAPED_QUOTED}|${PLAIN_QUOTED}`;
const SECRET_VALUE = `(${QUOTED}|(?!["'])\\S+)`;
// (to the line's end from its first character, which is no space, so the
// spaces before it can split only one way: linear; trailing spaces trimmed
// in maskedValue)
// (a plain quote only: a key's value that starts with an escaped quote runs
// to the line's end, as an unquoted one does -- the medium on R1, 2)
const KEY_VALUE = `(${PLAIN_QUOTED}|(?!["'\\s])[^\\n]+)`;
// A value an earlier rule's tag starts is that rule's (it took the whole
// token): the tag stays. What follows it, if anything worth hiding, is
// masked too, except a URL's host (@github.com after a URL's token).
const TAG = /^<(?:jwt|basicAuth|githubToken|awsKey|token|apiKey|privateKey|secret)>/;
// (a YAML block indicator is no value: the value is on the lines after it)
const BLOCK_INDICATOR = /^[|>][-+]?\d*\s*$/;
// An unquoted value's trailing closing punctuation is the line's, not the
// value's ("passwd=abc" in a quoted argument, {token: abc}): kept.
const CLOSING = /["')\]},;]/;
// (a run at a text's end, read back from the end)
const trailingRun = (s, one) => {
  let i = s.length;
  while (i > 0 && one.test(s[i - 1])) i--;
  return s.slice(i);
};
const trailingSpace = (s) => s.slice(s.trimEnd().length);
// (where a value from a place to the line's end ends, its trailing spaces
// and closing punctuation kept: both read once per line)
function valueEnds(line) {
  const trimmed = line.trimEnd().length;
  const closing = trailingRun(line.slice(0, trimmed), /[)\]},;]/).length;
  return (from) => trimmed - Math.min(closing, Math.max(0, trimmed - from));
}
const SECRET_FORMS = [
  // (1.1) name = value at the line's start, written as an INI file writes
  // it -- a space before or after the = -- its value to the line's end, as a
  // YAML key's: an unquoted value holding spaces is masked whole (password =
  // Zq9 Wx7), a quoted one to its close. Written as a shell writes it
  // (PGPASSWORD=x psql), the value runs to whitespace, below: the command
  // after it stays
  new RegExp(`(^\\s*(?:-\\s+)?)(${SECRET_NAME})(["']?(?:\\s+=(?!=)\\s*|=(?!=)\\s+))${KEY_VALUE}`, 'gi'),
  // name = value, anywhere
  // (an = that starts == is a comparison, not an assignment)
  new RegExp(`(?<![A-Za-z0-9_])(${SECRET_NAME})(["']?\\s*=(?!=)\\s*)${SECRET_VALUE}`, 'gi'),
  // name: value as a key at the line's start (YAML), its value to the end
  new RegExp(`(^\\s*(?:-\\s+)?)(${SECRET_NAME})(\\s*:\\s*)${KEY_VALUE}`, 'gi'),
  // "name": value (JSON), or \"name\": value inside escaped JSON (R1)
  new RegExp(`(\\\\?["'])(${SECRET_NAME})\\1(\\s*:\\s*)${SECRET_VALUE}`, 'gi'),
  // { name: value } mid-line (an object literal, util.inspect)
  new RegExp(`([{,]\\s*)(${SECRET_NAME})(\\s*:\\s*)${SECRET_VALUE}`, 'gi'),
  // (A-redact-2) name: value mid-line, after a space (echo config: password:
  // x), for the password family and compound names (api_key, X-Auth-Token);
  // a bare token or secret there is error text ("Invalid token: abc"), and a
  // value with no letter or digit (Unexpected token: ")") is no value
  new RegExp(`([\\s"'(\\[])(${MIDLINE_NAME})(\\s*:\\s*)${KEY_VALUE}`, 'gi')
];
// (a tail kept after a tag is a URL's host -- @ then a dotted name or
// localhost, an optional port, then / ? # or the end -- as after
// x-access-token:<githubToken>; anything else after a tag is masked too:
// the reviewer's ruling on A-redact-2)
const HOST_TAIL = /^@(?:localhost|[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+)(?::\d{1,5})?(?:[/?#]|$)/;
// a value masked whole, its quotes (and an unquoted one's trailing closing
// punctuation) kept -> the replacement, or null to leave it
function maskedValue(value, tag, toEnd = false) {
  // (an escaped quote -- \" or \' -- is a value's quote too: R1)
  const quote = /^\\["']/.test(value) ? value.slice(0, 2) : (/^["']/.test(value) ? value[0] : '');
  // (closed when it ends with its quote after an even run of backslashes; an
  // escaped quote closes at the next escaped quote, as QUOTED takes it)
  const closed = quote !== '' && value.length >= 2 * quote.length && value.endsWith(quote) &&
    (quote.length === 2 || /(?:^|[^\\])(?:\\\\)*.$/.test(value.slice(0, -1) + 'x'));
  const inner = value.slice(quote.length, closed ? -quote.length : undefined);
  const tagged = TAG.exec(inner);
  if (tagged != null) {
    const rest = inner.slice(tagged[0].length);
    // (in a value quoted and closed, or one that runs to the line's end, what
    // follows the tag after a space is the value's own: masked, unless it is
    // only tags already counted)
    if ((closed || (toEnd && quote === '')) && /^\s/.test(rest) && /[A-Za-z0-9]/.test(rest.replace(/<[A-Za-z]+>/g, ''))) {
      const space = /^\s+/.exec(rest)[0];
      const trailing = toEnd && quote === '' ? trailingSpace(rest) : '';
      return {text: quote + tagged[0] + space + tag + (closed ? quote : '') + trailing, counted: true};
    }
    // (a tag followed by a quote, a space or closing punctuation was the
    // whole value: the rest is the line's)
    // (a tail an earlier form already masked is masked to the value's end
    // with it, counted once: anything past it but spaces is the value's)
    if (/^<secret>/.test(rest)) {
      if (/^<secret>\s*$/.test(rest)) return null;
      return {text: quote + tagged[0] + tag + (closed ? quote : ''), counted: false};
    }
    if (!/[A-Za-z0-9]/.test(rest) || HOST_TAIL.test(rest) || /^["'\s),;\]}]/.test(rest)) return null;
    return {text: quote + tagged[0] + tag + (closed ? quote : ''), counted: true};
  }
  const trailing = quote === '' ? trailingSpace(value) : '';
  // (closing punctuation is kept after a value of one word; a value that runs
  // over spaces to the line's end is masked to it)
  const one = !(toEnd && /\s/.test(value.trimEnd()));
  const kept = quote === '' ? (one ? trailingRun(value.trimEnd(), CLOSING) : '') : (closed ? quote : '');
  return {text: quote + tag + kept + trailing, counted: true};
}
// (the high on #11, F6a) A value that opens a bracket -- an array or an
// object under a secret's name -- runs to its matching close, each bracket
// closed by its own kind, quoted strings in it (plain or escaped) skipped
// whole. An escaped string's quote, \" at the escaped level, closes it when
// its run of backslashes is 4k+1 -- \" or \\\\\" (the inner string's own
// backslash, then its close) -- never 3 (\\\" is the inner string's escaped
// quote). A mismatched close, or none, runs to the line's end: fails closed.
// -> the index after it
function bracketEnd(text, from) {
  const want = [];
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (c === '\\' && (text[i + 1] === '"' || text[i + 1] === "'")) {
      const q2 = text.slice(i, i + 2);
      let j = i + 2;
      for (;;) {
        j = text.indexOf(q2, j);
        if (j === -1) return text.length;
        let run = 0;
        for (let k = j - 1; k >= 0 && text[k] === '\\'; k--) run++;
        if (run % 4 === 0) break;
        j += 1;
      }
      i = j + 1;
    } else if (c === '"' || c === "'") {
      const close = closingQuote(text, c, i + 1);
      if (close === -1) return text.length;
      i = close;
    } else if (c === '[' || c === '{') {
      want.push(c === '[' ? ']' : '}');
    } else if (c === ']' || c === '}') {
      if (want.pop() !== c) return text.length;
      if (want.length === 0) return i + 1;
    }
  }
  return text.length;
}
// Each form is scanned forward. A match that is masked consumes its value;
// one that is skipped (a setting, a tally, a block indicator) consumes only
// its name and its = or :, so a value that opens a quote never closed
// can't swallow a secret after it (the reviewer's re-probe of #4, 1).
function scanForm(text, re, parts, tag, keep, toEnd = false) {
  let out = '';
  let pos = 0;
  let n = 0;
  re.lastIndex = 0;
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    const {name, value: matched} = parts(m);
    const head = m[0].length - matched.length;
    const start = m.index + head;
    if (text[start] === '[' || text[start] === '{') {
      // (a bracketed value: masked whole, to its close where a value can end
      // after it, else to the line's end; never less than the match itself.
      // A name kept whatever its value is kept before the scan: linear)
      if (keep(name, matched)) {
        re.lastIndex = start;
        continue;
      }
      // (a quote right after the close is no end: it is more of the value --
      // the second medium on F6a)
      const close = bracketEnd(text, start);
      let end = close;
      if (end < text.length && !/[\s,;)\]}]/.test(text[end])) end = text.length;
      end = Math.max(end, start + matched.length);
      // (an earlier rule's tag alone in brackets that close is that rule's:
      // left, not counted again)
      const inner = text.slice(start + 1, close - 1).trim().replace(/^["']|["']$/g, '');
      const tagged = TAG.exec(inner);
      if (end === close && /[\]}]/.test(text[close - 1]) && tagged != null && tagged[0] === inner) {
        re.lastIndex = end;
        continue;
      }
      out += text.slice(pos, start) + tag;
      pos = end;
      re.lastIndex = end;
      n++;
      continue;
    }
    const value = matched;
    if (keep(name, value)) {
      re.lastIndex = m.index + head;
      continue;
    }
    const r = maskedValue(value, tag, toEnd);
    if (r == null) {
      re.lastIndex = m.index + head;
      continue;
    }
    out += text.slice(pos, m.index + head) + r.text;
    pos = m.index + m[0].length;
    if (r.counted) n++;
  }
  return {text: out + text.slice(pos), n};
}
// (a boolean is never a secret, nor GitHub Actions' "secrets: inherit")
const keptSecret = (name, value) => BLOCK_INDICATOR.test(value) || /^(?:true|false)$/i.test(value.trimEnd()) ||
  (/^secrets$/i.test(name) && /^inherit\s*$/.test(value)) ||
  (STANDALONE.test(name) && PLAIN_SETTING.test(value.trimEnd())) ||
  (!STRONG_IN_NAME.test(name) && !SECRET_END.test(name) && ((WEAK_SUFFIXED.test(name) && PLAIN_SETTING.test(value.trimEnd())) || WEAK_SETTING.test(name)));
// (after a GitHub Actions marker, the line-start key form takes no bare
// token, secret or credentials whose value is prose -- words with spaces:
// ##[error]Token: expired, run gh auth login is error text, as mid-line (the
// medium on R2, 3); a one-word value is a secret: ##[debug]token: <value>,
// core.debug's (its second medium, 1))
const BARE_SECRET_WORD = /^(?:tokens?|secrets?|credentials?)$/i;
const [LINE_START_ASSIGN, ASSIGN, LINE_START_KEY] = SECRET_FORMS;
function maskSecrets(line, tag, opts = {}) {
  let n = 0;
  let text = line;
  SECRET_FORMS.forEach((re) => {
    // (the mid-line form alone takes a value with no letter or number for
    // no value -- "Unexpected token: )"; anywhere else such a value is a
    // secret like any other: a value of symbols, or of non-Latin letters)
    // (authorization is a name only with =: as a key, the header rules take
    // it, and prose -- "Missing header, Authorization: required" -- stays)
    const base = (re === ASSIGN || re === LINE_START_ASSIGN) ? keptSecret : (name, value) => /^authorization$/i.test(name) || keptSecret(name, value);
    const keep = re === LINE_START_ASSIGN ? (name, value) => base(name, value) || ((STANDALONE.test(name) || (!STRONG_IN_NAME.test(name) && !SECRET_END.test(name))) && base(name, value.split(/\s/)[0]))
      : re === SECRET_FORMS[SECRET_FORMS.length - 1] ? (name, value) => !/[\p{L}\p{N}]/u.test(value) || base(name, value)
      : (re === LINE_START_KEY && opts.marked === true) ? (name, value) => (BARE_SECRET_WORD.test(name) && !/^(?:\\?["']|[[{])/.test(value) && /\s/.test(value.trim())) || base(name, value) : base;
    // (the line-start forms' values run to the line's end)
    const r = scanForm(text, re, (m) => (re === ASSIGN ? {name: m[1], value: m[3]} : {name: m[2], value: m[4]}), tag, keep,
      re === LINE_START_ASSIGN || re === LINE_START_KEY);
    text = r.text;
    n += r.n;
  });
  return {text, n};
}

// (the reviewer's high, 3, and its medium, 2-3, 8) Secrets that come without
// "name = value":
// - a header: at the line's start (curl -v's "> " and "< " too), after a
//   quote (its name quoted too, as JSON's), or after -H/--header: a
//   hyphenated name ending in a secret word (X-Api-Key, X-Auth-Token),
//   Authorization or Proxy-Authorization, Cookie or Set-Cookie. Its value:
//   a quoted one inside its quotes, else to the quote the header opened
//   with, else to the line's end (a scheme and its credential together,
//   every cookie). cache-key and primary-key are no secret names;
// - a command-line flag naming a secret, its value the next word or a
//   quoted string (--password s3cr3t, --password "s3 cr3t"), not a flag that
//   names a file, a path or the like (--token-file /etc/app/tok);
// - mysql's own -p<password> (quoted too), only on a line that runs mysql,
//   mysqldump, mysqladmin or mariadb (-p8080:80 is docker's port).
const HEADER_NAME = `(?:[A-Za-z0-9]{1,32}-){1,6}[A-Za-z0-9]{0,32}(?:${STRONG}|${WEAK})|(?:proxy-)?authorization|(?:set-)?cookie`;
// (A-redact-2: also after a space, a { or a , -- echo X-Api-Key: …,
// util.inspect's { Authorization: '…' })
// (no alternative that ends in \\s+ takes a \\s* after it, nor does the
// space, { or , one)
// (the medium on R1, 5: a header name inside escaped JSON, \"Cookie\":, is
// a header too)
const HEADER = new RegExp(`((?:^|\\s)[<>]\\s+|(?:^|\\\\?["'])\\s*|(?:^|\\s)(?:-H|--header)\\s+(?:["']\\s*)?|[\\s{,])(${HEADER_NAME})(\\\\?["']?)(\\s*:\\s*)`, 'gi');
// (a plain number: one with an exponent or other letters fails closed)
const JSON_LITERAL = /^(?:-?\d+(?:\.\d+)?|true|false|null)(?=\s*(?:[,}\]]|$))/;
// the index of the quote q that closes a string from `from`, a backslash
// escaping the character after it; -1 if none closes it
// (literal: a backslash in a shell's single-quoted argument, -H '…'; an
// escape everywhere else, as in JSON, Python or JS text)
function closingQuote(line, q, from, literal = false) {
  for (let i = from; i < line.length; i++) {
    if (!literal && line[i] === '\\') i++;
    else if (line[i] === q) return i;
  }
  return -1;
}
// (the separator may hold an =: --password = <value> -- the high on #11, F4)
const FLAG = new RegExp(`((?:^|\\s)--?(${SECRET_NAME}))(\\s+(?:=\\s*)?)(${QUOTED}|(?![-<])\\S+)`, 'gi');
const NOT_A_SECRET_FLAG = /[_-](?:file|path|dir|env|url|name|type|id|count|length|size|var|header)$|^no-/i;
const MYSQL = /(?:^|[\s/])(?:mysql|mysqldump|mysqladmin|mariadb)(?:\s|$)/;
const MYSQL_P = new RegExp(`(\\s-p)(${QUOTED}|(?!["'])\\S+)`, 'g');
// (A-redact-2) a password after -p and a space, on a line that runs a
// command whose -p is one: docker login, sshpass, mysql and its kin;
// curl's -u/--user user:password (the user kept)
// (the medium on A-redact-2: each -p is its own command's -- sshpass's first,
// glued or not, and docker login's before any ; | or & -- never another
// command's port; mysql's is the glued -p<password> below. A value starting
// with - is taken too: fail closed)
const SSHPASS_P = new RegExp(`(\\bsshpass\\s+-p\\s*)(${QUOTED}|\\S+)`, 'g');
const DOCKER_LOGIN_P = new RegExp(`(\\bdocker\\s+login\\b[^;|&\\n]*?\\s-p\\s+)(${QUOTED}|\\S+)`, 'g');
// curl's (or wget's) user:password, -u or --user, glued, with = or a space,
// the user possibly empty, the value quoted or not; uid:gid (docker's
// --user 1001:121) is no password
const CURL_LINE = /\b(?:curl|wget)\b/;
const CURL_USER = new RegExp(`((?:^|\\s)(?:-u|--user)(?:=|\\s*)(["']?)[^\\s:"']{0,256}:)`, 'g');
function maskHeadersAndFlags(line, tag) {
  let n = 0;
  // headers and cookies: one forward scan, each value replaced whole
  let out = '';
  let pos = 0;
  let valueEnd = null;
  HEADER.lastIndex = 0;
  for (let m = HEADER.exec(line); m !== null; m = HEADER.exec(line)) {
    // (mid-line after a space, { or , a bare Authorization or Cookie is a
    // header only with a quoted value -- util.inspect's { Authorization:
    // '…' }; unquoted it is text: "Missing header, Authorization: required")
    if (m.index > 0 && /^[\s{,]$/.test(m[1]) && !m[2].includes('-') && !/^\\?["']/.test(line.slice(m.index + m[0].length))) continue;
    let from = m.index + m[0].length;
    const opened = m[1].trimEnd();
    const openQuote = /["']$/.test(opened) && m[3] === '' ? opened.slice(-1) : null;
    let end;
    if (line.startsWith('\\"', from) || line.startsWith("\\'", from)) {
      // an escaped quoted value: to the next escaped quote whose backslash is
      // unescaped, else to the line's end
      const q2 = line.slice(from, from + 2);
      from += 2;
      let close = line.indexOf(q2, from);
      while (close > 0 && line[close - 1] === '\\') close = line.indexOf(q2, close + 1);
      // (closed only where a value can end, as ESCAPED_QUOTED: else to the
      // line's end -- the second medium on R1, 2)
      if (close !== -1 && close + 2 < line.length && !/[\s,;)\]}"']/.test(line[close + 2])) close = -1;
      end = close === -1 ? line.length : close;
    } else if (line[from] === '"' || line[from] === "'") {
      const q = line[from];
      from += 1;
      const close = closingQuote(line, q, from);
      end = close === -1 ? line.length : close;
    } else if (openQuote != null) {
      const shellSingle = openQuote === "'" && /(?:-H|--header)\s+'$/.test(opened);
      let close = closingQuote(line, openQuote, from, shellSingle);
      // (a value that ends in a backslash before its quote may have meant
      // the quote as its own: fail closed, to the next quote or the end)
      while (shellSingle && close > from && line[close - 1] === '\\') close = line.indexOf(openQuote, close + 1);
      end = close === -1 ? line.length : close;
    } else if (m[3] !== '' && JSON_LITERAL.test(line.slice(from))) {
      // a quoted name with a JSON number, true, false or null: that literal
      end = from + JSON_LITERAL.exec(line.slice(from))[0].length;
    } else if (m[3] !== '') {
      // a quoted name with any other unquoted value: to the line's end, its
      // trailing closing punctuation kept (fail closed: a scheme and its
      // credential, every cookie)
      if (valueEnd === null) valueEnd = valueEnds(line);
      end = valueEnd(from);
    } else end = line.length;
    if (end <= from || TAG.test(line.slice(from))) continue;
    out += line.slice(pos, from) + tag;
    pos = end;
    n++;
    HEADER.lastIndex = end;
  }
  let text = out + line.slice(pos);
  const flags = scanForm(text, FLAG, (m) => ({name: m[2], value: m[4]}), tag,
    (name, value) => NOT_A_SECRET_FLAG.test(name) || (!STRONG_IN_NAME.test(name) && !SECRET_END.test(name) &&
      (WEAK_SETTING.test(name) || (STANDALONE.test(name) && PLAIN_SETTING.test(value)))));
  text = flags.text;
  n += flags.n;
  for (const re of [SSHPASS_P, DOCKER_LOGIN_P]) {
    text = text.replace(re, (whole, flag, value) => {
      const r = maskedValue(value, tag);
      if (r == null) return whole;
      if (r.counted) n++;
      return flag + r.text;
    });
  }
  if (CURL_LINE.test(text)) {
    let out2 = '';
    let at = 0;
    CURL_USER.lastIndex = 0;
    for (let m = CURL_USER.exec(text); m !== null; m = CURL_USER.exec(text)) {
      const from = m.index + m[0].length;
      const quote = m[2];
      let end;
      if (quote !== '') {
        const close = closingQuote(text, quote, from);
        end = close === -1 ? text.length : close;
      } else {
        const stop = text.slice(from).search(/[\s"']/);
        end = stop === -1 ? text.length : from + stop;
      }
      const pass = text.slice(from, end);
      if (pass === '' || TAG.test(pass) || (/^\d+$/.test(pass) && /:\s*$/.test(m[0]) && /[\s=]\d+:$/.test(m[0]))) continue;
      out2 += text.slice(at, from) + tag;
      at = end;
      n++;
      CURL_USER.lastIndex = end;
    }
    text = out2 + text.slice(at);
  }
  if (MYSQL.test(text)) {
    text = text.replace(MYSQL_P, (whole, flag, value) => {
      const r = maskedValue(value, tag);
      if (r == null) return whole;
      if (r.counted) n++;
      return flag + r.text;
    });
  }
  return {text, n};
}

const BARE_AWS = /(?<![A-Za-z0-9/+])(?=[A-Za-z0-9/+]{0,39}[A-Z])(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}[0-9])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/g;
// (a run that starts at a well-known root directory is a path: a key starts
// that way about once in 64^5)
const PATH_ROOT = /^\/(?:home|Users|opt|usr|var|tmp|etc|mnt|srv|root|private|workspace|__w|github|runner|builds|app|src|lib|bin|data)\//;
function maskBareAws(line, tag) {
  let n = 0;
  const text = line.replace(BARE_AWS, (k) => {
    if (PATH_ROOT.test(k)) return k;
    n++;
    return tag;
  });
  return {text, n};
}

// (1.1) Characters no one sees -- format characters and those Unicode says to
// show nothing for (listed below) -- inside a token split it, so no pattern
// sees it whole. Each run of them is removed before any rule reads the line,
// by ch-step-log-clean's rule (its visibleText), with the characters below: a
// run is a space where a screen shows one -- a filler -- next to a space or
// at the line's start or end (here, between two other characters outside a
// word, a filler is kept as written), where a letter, digit, _, / or + meets
// a token's head (x<ZWSP>ghp_…), or where an exact-length token ends and a
// word follows (AKIA…<ZWSP>word); and here also where the word before it is a secret's
// name and a letter, digit, _, / or + follows, any run (--password<ZWSP>value
// keeps its separator: fail closed;
// both readings are masked, below);
// anywhere else it is removed. C0 and C1 controls and lone surrogates are
// ch-step-log-clean's to remove, as before. One pass, linear.
// (every character Unicode marks as a format character, Cf, or as one to
// show nothing for, Default_Ignorable_Code_Point -- which hold the
// zero-width ones, bidi controls, fillers, variation selectors and tags --
// and the braille blank, a filler too: by property, never a hand list, so
// a new one is covered as soon as Node's Unicode tables include it)
const ZERO_WIDTH = /[\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]+/gu;
// (a copy for replace, which resets a global pattern's lastIndex: the scan
// below would start over)
const ZERO_WIDTH_ANY = new RegExp(ZERO_WIDTH.source, 'gu');
const FILLER = /[\u115f\u1160\u2800\u3164\uffa0]/u;
const NOT_FILLER = /[^\u115f\u1160\u2800\u3164\uffa0]/gu;
const GAP_WORD = /[0-9A-Za-z_+/]/;
// (a tail holding none of a name's words is no name: NAME_END's scan skipped)
const NAME_WORD = /pass|pwd|auth|secret|token|key|credential|bearer|basic/i;
const nameEnds = (tail) => NAME_WORD.test(tail) && NAME_END.test(tail);
// (a run inside a name may be a space or nothing: --pass<ZWSP>word hunter2 is
// --password's value read whole, --password<ZWSP>mysecret is a value after
// its name. Where the run is written as a space after a name, its place is
// recorded: redactLines masks what either reading masks, or, where a rule
// masked part of a name, from the place to the end.
// At most 64 characters of the word are read; past that, the line is masked
// from its first such place to its end.)
const NAME_REST = /^[A-Za-z0-9_-]{0,64}/;
// (one more, to tell a word of 64 from a longer one)
const NAME_OVER = /^[A-Za-z0-9_-]{0,65}/;
// (ch-step-log-clean's TOKEN_HEAD, MID_TOKEN and TOKEN_TAIL, copied)
const TOKEN_HEAD = /^(?:gh[oprsu]_|github_pat_|glpat-|xox[baprs]-|[sr]k_(?:live|test)_|sk-|AIza|npm_|hf_|do[opr]_v1_|AKIA|ASIA|eyJ|MII|MIG|MHc|b3BlbnNzaC1rZXktdjE|v1\.|(?:[Bb]earer|BEARER|[Bb]asic|BASIC)\s)/;
// (each tested on the tail's last characters, as many as its one length:
// a pattern anchored only at $ is tried from every start of the tail, which
// on a long hex-like run was read many times over)
const MID_TOKEN = /^[A-Za-z0-9_-]{16}$/;
const midToken = (tail) => MID_TOKEN.test(tail.slice(-16));
const TAIL_KEYS = [[20, /^(?:AKIA|ASIA)[0-9A-Z]{16}$/, /\w/], [39, /^AIza[0-9A-Za-z_-]{35}$/, null], [40, /^npm_[A-Za-z0-9]{36}$/, null],
  [43, /^v1\.[0-9a-f]{40}$/, null], [40, /^[0-9a-f]{40}$/, /[0-9a-f]/]];
// (an exact-length token ends the tail; AKIA's \b and the bare hex's
// lookbehind read the character before it)
const tokenTail = (tail) => TAIL_KEYS.some(([n, re, notBefore]) => tail.length >= n && re.test(tail.slice(-n)) &&
  (notBefore == null || tail.length === n || !notBefore.test(tail[tail.length - n - 1])));
function visibleText(line, splits = null) {
  ZERO_WIDTH.lastIndex = 0;
  if (!ZERO_WIDTH.test(line)) return line;
  // (the pieces kept, and the last 64 characters written: read without
  // flattening what is written so far, so the pass stays linear)
  const out = [];
  let tail = '';
  let written = 0;
  const write = (piece) => {
    out.push(piece);
    written += piece.length;
    tail = (tail.length + piece.length > 64) ? (tail + piece.slice(-64)).slice(-64) : tail + piece;
  };
  // (the line without its runs, made once: what follows a run, past any
  // later run, is read from it at the run's place, never rebuilt per run)
  const visible = line.replace(ZERO_WIDTH_ANY, '');
  let removed = 0;
  let pos = 0;
  ZERO_WIDTH.lastIndex = 0;
  for (let m = ZERO_WIDTH.exec(line); m !== null; m = ZERO_WIDTH.exec(line)) {
    if (m.index > pos) write(line.slice(pos, m.index));
    pos = m.index + m[0].length;
    // (the text after the run, past any later run, at most 24 characters)
    const at = m.index - removed;
    removed += m[0].length;
    const ahead = visible.slice(at, at + 24);
    const lastChar = tail[tail.length - 1] || '';
    const inWord = GAP_WORD.test(lastChar) && GAP_WORD.test(ahead[0] || '');
    const glued = GAP_WORD.test(lastChar) && ((TOKEN_HEAD.test(ahead) && !midToken(tail)) || (inWord && tokenTail(tail)));
    const space = FILLER.test(m[0]);
    const named = inWord && nameEnds(tail);
    if (named && splits != null) {
      const word = NAME_OVER.exec(visible.slice(at, at + 65))[0];
      splits.push(written);
      if (word.length > 64) splits.long = true;
    }
    if (glued || named) write(' ');
    else if (space && !inWord) {
      // (kept as its blank fillers alone, and never between a secret's name,
      // bare or in plain quotes, and its = or :)
      const beforeValue = /^[=:]/.test(ahead) && nameEnds(tail.replace(/["']$/, ''));
      write(/\S/.test(lastChar) && /\S/.test(ahead[0] || '') && !beforeValue ? m[0].replace(NOT_FILLER, '') : ' ');
    }
  }
  out.push(line.slice(pos));
  return out.join('');
}

// A URL's credentials, ://user:password@ or ://<a user long enough to be a
// token>@, found in one linear pass (the regex it replaces,
// /:\/\/(?:[^/:\s]{0,1024}:(?!\d{1,5}(?:[/?#]|$))[^\s]{1,1024}|[^/:@\s]{16,1024})@/g,
// gives the same matches, but rescanned up to 1024 characters from every
// :// start: a line of ://a: was read many times over). The
// next stop, the next space and the last @ are computed once.
const URL_SPACE = /\s/;
const URL_PORT = /^\d{1,5}(?:[/?#]|$)/;
function maskUrlAuth(line, tag) {
  if (!line.includes('://')) return {text: line, n: 0};
  const len = line.length;
  // stopA[i]: the first index >= i holding / : or a space; stopB[i]: / : @ or a space;
  // space[i]: the first space at or after i; lastAt[i]: the last @ at or before i
  const stopA = new Int32Array(len + 1);
  const stopB = new Int32Array(len + 1);
  const space = new Int32Array(len + 1);
  stopA[len] = stopB[len] = space[len] = len;
  for (let i = len - 1; i >= 0; i--) {
    const c = line[i];
    const sp = URL_SPACE.test(c);
    space[i] = sp ? i : space[i + 1];
    stopA[i] = (sp || c === '/' || c === ':') ? i : stopA[i + 1];
    stopB[i] = (sp || c === '/' || c === ':' || c === '@') ? i : stopB[i + 1];
  }
  const lastAt = new Int32Array(len);
  for (let i = 0, at = -1; i < len; i++) { if (line[i] === '@') at = i; lastAt[i] = at; }
  let out = '';
  let pos = 0;
  let n = 0;
  for (let p = line.indexOf('://'); p !== -1; p = line.indexOf('://', p + 1)) {
    if (p < pos) continue;
    const s = p + 3;
    let end = -1; // the @ that ends the match
    // a user, then a password (not a port) up to the last @ within 1024 non-space characters
    const c = stopA[s];
    if (c < len && line[c] === ':' && c - s <= 1024 && !URL_PORT.test(line.slice(c + 1, c + 7))) {
      const limit = Math.min(c + 1025, space[c + 1] - 1, len - 1);
      const at = limit >= c + 2 ? lastAt[limit] : -1;
      if (at >= c + 2) end = at;
    }
    // a user long enough to be a token, then @
    if (end === -1) {
      const b = stopB[s];
      if (b < len && line[b] === '@' && b - s >= 16 && b - s <= 1024) end = b;
    }
    if (end === -1) continue;
    out += line.slice(pos, p) + tag;
    pos = end + 1;
    n++;
  }
  return {text: out + line.slice(pos), n};
}

// URL-encoded userinfo, user%3Apassword%40host, found in one linear pass
// (the regex it replaces,
// /(?:(?<=%2F%2F)|(?<![A-Za-z0-9._~%+-]))(?:[A-Za-z0-9._~+-]|%(?!3A)[0-9A-F]{2}){0,256}%3A(?!%2F%2F)(?:[^\s%&"'<>]|%[0-9A-F]{2}){1,1024}%40(?=[A-Za-z0-9])/gi,
// with an IPv6 host's encoded bracket, %5B, taken as a host too, gives the
// same matches on a line with none of the rules' own tags, but read up to 1024 units on from every %3A: a
// line of =%3A was read many times over). A %XX is one unit, the others one
// character each, the same from wherever a run starts: so where each run
// ends, how many units come before each place, and the last %40 before a
// host at or before each place are computed once, and each start is
// decided in constant time.
const ENC_USER = /[A-Za-z0-9._~+-]/;
const ENC_BEFORE = /[A-Za-z0-9._~%+-]/;
const ENC_NOT_PASS = /[\s%&"'<>]/;
const ENC_HEX = /[0-9A-Fa-f]/;
const ENC_HOST = /[A-Za-z0-9]/;
// (an IPv6 host's bracket, encoded)
const ENC_V6 = /^%5B$/i;
// (one of the rules' own tags, read as one unit inside a user or a password:
// an earlier rule masked part of it; never where a run starts)
// (a tag is read whole; the bounds count its characters)
const ENC_TAG = /<(?:apiKey|awsKey|basicAuth|card|email|githubToken|ipv4|jwt|phone|privateKey|secret|token)>/y;
function maskUrlEncodedAuth(line, tag) {
  if (!/%3A/i.test(line) || !line.includes('%40')) return {text: line, n: 0};
  const len = line.length;
  const pct = new Uint8Array(len + 1); // a %XX starts here
  for (let i = 0; i + 2 < len; i++) pct[i] = (line[i] === '%' && ENC_HEX.test(line[i + 1]) && ENC_HEX.test(line[i + 2])) ? 1 : 0;
  const is3A = (i) => pct[i] === 1 && line[i + 1] === '3' && (line[i + 2] === 'A' || line[i + 2] === 'a');
  const tagLen = (i) => {
    if (line[i] !== '<') return 0;
    ENC_TAG.lastIndex = i;
    return ENC_TAG.test(line) ? ENC_TAG.lastIndex - i : 0;
  };
  // units[i]: how many units start before i; unitAt[k]: where unit k starts
  const units = new Int32Array(len + 1);
  const unitAt = new Int32Array(len + 1);
  let k = 0;
  for (let i = 0; i < len; i++) {
    const inner = (i >= 1 && pct[i - 1] === 1) || (i >= 2 && pct[i - 2] === 1);
    units[i] = k;
    if (!inner) unitAt[k++] = i;
  }
  units[len] = k;
  unitAt[k] = len;
  // userEnd[i], passEnd[i]: where a user's or a password's run from i ends
  const userEnd = new Int32Array(len + 3);
  const passEnd = new Int32Array(len + 3);
  for (let i = len; i < len + 3; i++) userEnd[i] = passEnd[i] = len;
  for (let i = len - 1; i >= 0; i--) {
    if (pct[i] === 1) {
      userEnd[i] = is3A(i) ? i : userEnd[i + 3];
      passEnd[i] = passEnd[i + 3];
    } else if (tagLen(i) > 0) {
      userEnd[i] = userEnd[i + tagLen(i)];
      passEnd[i] = passEnd[i + tagLen(i)];
    } else {
      userEnd[i] = ENC_USER.test(line[i]) ? userEnd[i + 1] : i;
      passEnd[i] = ENC_NOT_PASS.test(line[i]) ? i : passEnd[i + 1];
    }
  }
  // lastAt[i]: the last %40 at or before i with a host after it
  const lastAt = new Int32Array(len);
  for (let i = 0, at = -1; i < len; i++) {
    if (pct[i] === 1 && line[i + 1] === '4' && line[i + 2] === '0' && i + 3 < len && (ENC_HOST.test(line[i + 3]) || ENC_V6.test(line.slice(i + 3, i + 6)))) at = i;
    lastAt[i] = at;
  }
  const slashes = (i) => i + 6 <= len && line.slice(i, i + 6).toUpperCase() === '%2F%2F';
  let out = '';
  let pos = 0;
  let n = 0;
  for (let s = 0; s < len; s++) {
    if (!(s === 0 || !ENC_BEFORE.test(line[s - 1]) || (s >= 6 && slashes(s - 6))) || tagLen(s) > 0) continue;
    const u = userEnd[s];
    if (!is3A(u) || units[u] - units[s] > 256 || slashes(u + 3)) continue;
    const p = u + 3;
    const far = units[p] + 1024 <= k ? unitAt[units[p] + 1024] : len;
    const bound = Math.min(passEnd[p] - 3, far);
    const at = bound >= 0 && bound < len ? lastAt[bound] : -1;
    if (at <= p) continue;
    out += line.slice(pos, s) + tag;
    pos = at + 3;
    n++;
    s = pos - 1;
  }
  return {text: out + line.slice(pos), n};
}

// Applied in this order, to every line, after private key blocks are gone.
// A URL's credentials before a token type, so a token used as a URL password
// is masked (and counted) once.
const PATTERNS = [
  {type: 'jwt', tag: '<jwt>', mask: maskJwts},
  // A password is required: a bare user (ssh://git@github.com) is no secret.
  // A password, or a user long enough to be a token (https://glpat-…@host);
  // a short bare user (ssh://git@github.com) is no secret.
  // (a user part may hold an @ -- svc@corp.com -- and a password a /: the
  // password runs to the authority's last @ before a space, bounded; a port
  // and a path are no password -- the high on B's report PR)
  {type: 'basicAuthUrl', tag: '://<basicAuth>@', mask: maskUrlAuth},
  {type: 'githubToken', tag: '<githubToken>', re: /(?<![A-Za-z0-9])(?:gh[oprsu]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/g},
  // (the reviewer's high, 4) GitHub's installation token v1.<40 hex> (a legacy
  // 40-hex token is masked below, only where a token is said to follow: a
  // bare 40-hex run is a commit SHA, which triage needs, and stays)
  {type: 'githubToken', tag: '<githubToken>', re: /(?<![A-Za-z0-9.])v1\.[0-9a-f]{40}(?![0-9a-f])/g},
  {type: 'awsKey', tag: '<awsKey>', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g},
  {type: 'awsKey', tag: '$1$2<awsKey>', re: /\b(aws_secret_access_key)(\s*[=:]\s*)["']?[A-Za-z0-9/+]{40}["']?/gi},
  {type: 'bearerToken', tag: '<token>', re: /\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi},
  {type: 'bearerToken', tag: '<token>', re: /\bbasic\s+[A-Za-z0-9+/]{16,}={0,2}/gi},
  {type: 'bearerToken', tag: '$1<token>', re: /(authorization:\s*)token\s+[A-Za-z0-9_-]{16,}/gi},
  // (4, after the Authorization header's own rules) a legacy 40-hex token
  // where a token is said to follow
  {type: 'githubToken', tag: '$1<githubToken>', re: /(\b(?:token|bearer)\s+)[0-9a-f]{40}(?![0-9A-Za-z])/gi},
  // Vendors' key shapes: Slack, Stripe (secret and restricted), Google, npm;
  // (4) GitLab, Anthropic, OpenAI (project and legacy), and a Slack webhook
  // URL (its path is the secret).
  {type: 'apiKey', tag: '<apiKey>', re: /(?<![A-Za-z0-9])(?:xox[baprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{32,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|hf_[A-Za-z0-9]{30,}|do[opr]_v1_[A-Za-z0-9]{40,})(?![A-Za-z0-9_-])/g},
  // (A-redact-2) a SAS signature, in a query or an Azure connection string
  {type: 'apiKey', tag: '$1<apiKey>', re: /((?:^|[?&;\s]|%26)sig(?:=|%3D))[^&;\s"']{1,2048}/gi},
  {type: 'apiKey', tag: '<apiKey>', re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{1,256}/g},
  // (4; the medium, rounds 1-3) a bare AWS secret access key: exactly 40
  // base64 characters, with an upper and a lower case letter and a digit (a
  // commit SHA has no upper case), not part of a longer base64 run (next to
  // . - _ = or a word it still is: the medium's fourth round). After Basic,
  // Bearer and the vendors' keys, so their tokens stay theirs whole. A path
  // whose run is exactly 40 such characters is masked too: no key leaks.
  {type: 'awsKey', tag: '<awsKey>', mask: maskBareAws},
  // (4) a bare PEM key body (no BEGIN line): base64 from MII, MIG or MHc (DER's
  // SEQUENCE header), 40 or more characters
  {type: 'privateKey', tag: '<privateKey>', re: /(?<![A-Za-z0-9/+])(?:M(?:II|IG|Hc)|b3BlbnNzaC1rZXktdjE)[A-Za-z0-9+/]{37,}={0,2}/g},
  // A secret assigned in an environment dump, a config or a command line: the
  // value goes (a quoted one whole), the name stays.
  {type: 'secret', tag: '<secret>', mask: maskHeadersAndFlags},
  {type: 'secret', tag: '<secret>', mask: maskSecrets},
  {type: 'email', tag: '<email>', mask: maskEmails},
  // (a URL's credentials written without a scheme -- svc@corp.com:<pw>@db --
  // reach the email rule first: the password after the address and a colon,
  // up to the next @, is masked too)
  {type: 'basicAuthUrl', tag: '<email>:<basicAuth>@', re: /<email>:[^\s@]{1,1024}@/g},
  {type: 'jwt', tag: '<jwt>', mask: maskGluedJwts},
  {type: 'card', tag: '<card>', mask: maskCards},
  {type: 'ipv4', tag: '<ipv4>', re: IPV4},
  {type: 'phone', tag: '<phone>', re: PHONE},
  {type: 'jwt', tag: '<jwt>', mask: maskJwtDigits},
  // (1.1) URL-encoded userinfo, user%3Apassword%40host, in a query value or
  // standing alone (url=https%3A%2F%2Fuser%3Apw%40host): user and password
  // go, the host stays. The user starts after %2F%2F or a character no user
  // holds, and holds no %3A (so a scheme, https%3A%2F%2F, is never a user);
  // the password runs to the last %40 before a host, bounded as a URL's.
  // (last, so each value an earlier rule takes is masked whole first)
  {type: 'basicAuthUrl', tag: '<basicAuth>%40', mask: maskUrlEncodedAuth},
];

const KEY_BEGIN = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;
const KEY_END = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;
const KEY_TAG = '<privateKey>';

// Private key blocks, within a line or across lines, each replaced by one tag;
// a block's inner lines are dropped, so three lines in are one line out. A
// block with no end masks everything after its start.
// (the medium on the reviewer's high, 1) A bare key body -- a whole line of
// base64 from MII, MIG or MHc (DER's SEQUENCE header), 40 or more characters,
// with no BEGIN line before it -- opens a block of its own: it and the base64
// lines after it are one tag, up to the first line that is not one. A
// continuation line is base64 only and looks like it (a digit, + / or =, or
// both cases), so a plain word ("next") ends it.
// (A-redact-2: and an OpenSSH key's, b3BlbnNzaC1rZXktdjE = "openssh-key-v1")
const BARE_BODY = /^\s*(?:M(?:II|IG|Hc)|b3BlbnNzaC1rZXktdjE)[A-Za-z0-9+/]{37,}={0,2}\s*$/;
const BODY_LINE = /^\s*[A-Za-z0-9+/]{1,100}={0,2}\s*$/;
const looksEncoded = (l) => /[0-9+/=]/.test(l) || (/[A-Z]/.test(l) && /[a-z]/.test(l));
// (1.1) An END line after a bare body -- right after its lines, or after
// its last, shorter one -- closes it: the END goes into the body's tag, and
// what follows the END on its line stays on the tag's line. A shorter last
// line with an END right after it is the body's tail whatever its length
// or look.
const KEY_END_LINE = /^\s*-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/;
const unmarked = (line) => {
  const mark = MARKER.exec(line);
  return (mark != null) ? line.slice(mark[0].length) : line;
};
// (written: the lines as written, when lines is a reading of them with
// invisible characters taken out. The ENDs on a line close at most as many
// blocks as the line as written holds: a run that splits an END adds none)
const endsIn = (line) => {
  let n = 0;
  KEY_END.lastIndex = 0;
  while (KEY_END.exec(line) !== null) n++;
  return n;
};
function maskKeyBlocks(lines, counts, src = [], written = null) {
  const out = [];
  let inside = false; // within a block opened on an earlier line
  let bare = false; // within a bare key body
  let tailTaken = false; // its shorter last line taken: only an END may follow
  let width = 0; // its lines' width: the first body line's
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const ends = written === null ? Infinity : endsIn(written[i]);
    let used = 0;
    // (a bare body is judged past a GitHub Actions marker, which stays on the
    // tag's line: debug logging prints each body line after its own -- the
    // medium on R2, 6)
    const mark = MARKER.exec(line);
    const body = (mark != null) ? line.slice(mark[0].length) : line;
    if (bare) {
      bare = false;
      if (KEY_END_LINE.test(body) && ends > 0) {
        // (closed as a BEGIN block's END closes it, below)
        inside = true;
      } else if (!tailTaken) {
        // a line as wide as the first goes on (keys are wrapped at 64, 76, or
        // what a tool chose); a shorter one is the last, taken if it looks
        // encoded and is 16 or more, ends with =, or has an END right after it
        const t = body.trim();
        if (BODY_LINE.test(body) && t.length >= Math.min(width, 64)) {
          bare = true;
          continue;
        }
        const endNext = i + 1 < lines.length && KEY_END_LINE.test(unmarked(lines[i + 1]));
        if (BODY_LINE.test(body) && ((t.length >= 16 && looksEncoded(t)) || t.endsWith('=') || endNext)) {
          bare = true;
          tailTaken = true;
          continue;
        }
      }
    }
    if (!inside && BARE_BODY.test(body)) {
      counts.privateKey++;
      out.push((mark != null ? mark[0] : '') + KEY_TAG);
      src.push([i]);
      bare = true;
      tailTaken = false;
      width = body.trim().length;
      continue;
    }
    let text = '';
    let pos = 0;
    let from = [];
    if (inside) {
      KEY_END.lastIndex = 0;
      const end = KEY_END.exec(line);
      if (end === null || used >= ends) continue; // an inner line: dropped
      used++;
      inside = false;
      pos = end.index + end[0].length;
      text = out.pop(); // the block's tag line takes the rest of this one
      from = src.pop();
    }
    for (;;) {
      KEY_BEGIN.lastIndex = pos;
      const begin = KEY_BEGIN.exec(line);
      if (begin === null) break;
      counts.privateKey++;
      text += line.slice(pos, begin.index) + KEY_TAG;
      KEY_END.lastIndex = begin.index + begin[0].length;
      const end = used < ends ? KEY_END.exec(line) : null;
      if (end !== null) used++;
      if (end === null) {
        inside = true;
        pos = line.length;
        break;
      }
      pos = end.index + end[0].length;
    }
    out.push(text + line.slice(pos));
    from.push(i);
    src.push(from);
  }
  return out;
}

// -> {lines, counts}: the lines with every match replaced by its tag, and how
// many matches of each type were replaced. A zero count is not evidence that
// the text holds no secret or personal data: the patterns are what they are.
// Every line given back is at most LINE_MAX characters, cut with … (the
// reviewer, 2026-11-13), as ch-step-log-clean and ch-step-error-patterns
// cut. Masked first, then cut: a line cut first could split a secret at
// the cut and leave the half in view unmatched. A line taken in may be up to
// IN_MAX (ch-step-log-clean's bound; a longer one is omitted whole, below): the
// rules are linear in it. A cut never falls between the halves of a
// surrogate pair.
const LINE_MAX = 500;
const IN_MAX = 20000;
function cutTo(t, max) {
  if (t.length <= max) return t;
  let end = max - 1;
  const c = t.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end--;
  return `${t.slice(0, end)}…`;
}
const cutLine = (t) => cutTo(t, LINE_MAX);
// A line over IN_MAX characters is never cut and kept: it is replaced whole
// by "(a line of N characters, omitted)" (the reviewer, 2026-11-13). A cut
// anywhere in it can split a secret, a token or a quoted value holding
// spaces (password="Zq9 Wx7 …"), whose head then matches no pattern; masks
// earlier in the line shrink it until that head is within the 500 kept.
// Lines that long do not help triage. ch-step-log-clean omits them the same
// way.
const omitted = (t) => (t.length > IN_MAX ? `(a line of ${t.length} characters, omitted)` : t);

// (the pre-work high on pack 1, R2) A GitHub Actions marker at a line's start
// -- ##[error], ##[warning], ##[debug], ##[notice], ##[command] -- is set
// aside while the line is masked and put back after: what follows it is the
// line's start for every rule anchored there (a YAML key, a header, mysql's
// command line).
const MARKER = /^##\[[a-z]+\]/;
function maskLine(line, counts) {
  const mark = MARKER.exec(line);
  const head = (mark != null) ? mark[0] : '';
  let out = line.slice(head.length);
  for (const p of PATTERNS) {
    if (p.mask) {
      const r = p.mask(out, p.tag, {marked: head !== ''});
      out = r.text;
      counts[p.type] += r.n;
      if (r.more !== undefined) for (const t of KIND_TYPE) if (t !== '') counts[t] += r.more[t];
    } else {
      out = out.replace(p.re, (...m) => {
        counts[p.type]++;
        return p.tag.replace(/\$(\d)/g, (_, i) => m[Number(i)]);
      });
    }
  }
  return head + out;
}
// (a line where an invisible run split a name, recorded by visibleText as
// the places of the spaces it wrote: what either reading masks is masked.
// The reading without those spaces is masked first; then each space goes
// back at its place, found by the name around it, and the line is masked
// again, so what the spaced reading masks is masked too. Two passes, so
// still linear. Where a name isn't found the same number of times before
// and after the first pass (a rule masked part of one), or a line holds
// more than 8 such places, everything from the first place to the line's
// end is masked: fail closed.)
const SPLITS_MAX = 8;
const AROUND = /[A-Za-z0-9_-]{0,64}$/;
function maskFrom(line, at, counts) {
  counts.secret++;
  return `${maskLine(line.slice(0, at), counts)} <secret>`;
}
function maskSplit(line, splits, counts) {
  const fallback = () => maskFrom(line, splits[0], counts);
  if (splits.length > SPLITS_MAX || splits.long === true) return fallback();
  // (the reading without the spaces, and each place's name in it)
  let joined = '';
  let from = 0;
  const names = [];
  for (const at of splits) {
    joined += line.slice(from, at);
    from = at + 1;
    const before = AROUND.exec(joined)[0];
    const after = NAME_REST.exec(line.slice(from, from + 64))[0];
    names.push({name: before + after, cut: before.length, at: joined.length - before.length});
  }
  joined += line.slice(from);
  const scratch = Object.fromEntries(TYPES.map((t) => [t, 0]));
  const once = maskLine(joined, scratch);
  // (each name found as many times in the masked line as in the joined one,
  // and the place's name the same one counted from the line's start)
  const count = (text, name) => {
    let n = 0;
    for (let i = text.indexOf(name); i !== -1; i = text.indexOf(name, i + name.length)) n++;
    return n;
  };
  const places = [];
  for (const {name, cut, at} of names) {
    if (name === '' || count(joined, name) !== count(once, name)) return fallback();
    let nth = 0;
    let i = joined.indexOf(name);
    for (; i !== -1 && i < at; i = joined.indexOf(name, i + name.length)) nth++;
    if (i !== at) return fallback();
    i = once.indexOf(name);
    for (let k = 0; k < nth && i !== -1; k++) i = once.indexOf(name, i + name.length);
    if (i === -1) return fallback();
    places.push(i + cut);
  }
  let spaced = '';
  let last = 0;
  for (const p of places.slice().sort((a, b) => a - b)) {
    spaced += `${once.slice(last, p)} `;
    last = p;
  }
  spaced += once.slice(last);
  for (const t of TYPES) counts[t] += scratch[t];
  return maskLine(spaced, counts);
}
// (a line that held a run is read a second way too, as it stands, the runs
// left in place, by the same rules. Both readings are placed on the line's
// own characters, with no invisible character and no space in any of them;
// from the first character the first reading may show and the second does
// not surely show, the line is masked to its end, from the start of what the
// first reading shows there: fail closed. Rounds are bounded: a third is the whole line.)
// (a tag the rules write: in both readings, only these are tags; a word in
// angle brackets the line holds as written is text in both)
const OWN_TAG = /<(?:apiKey|awsKey|basicAuth|card|email|githubToken|ipv4|jwt|phone|privateKey|secret|token)>/g;
const BLANK = /\s+/g;
const tally = () => Object.fromEntries(TYPES.map((t) => [t, 0]));
// (a reading, its pieces between tags, placed on the bare line: each piece
// as early as it can stand and as late as it can stand, so every placement
// lies between. Returns, per character of the bare line, whether every
// placement shows it (sure) and whether one may (may); null when the
// reading is not the bare line with parts replaced.)
// (the first place at or after from where piece stands in text, or -1:
// Knuth-Morris-Pratt, so a search reads text from from to the match's end
// once, and piece once, whatever the two hold)
function findFrom(text, piece, from) {
  const m = piece.length;
  if (m === 0) return from <= text.length ? from : -1;
  const fail = new Int32Array(m);
  for (let i = 1, k = 0; i < m; i++) {
    while (k > 0 && piece[i] !== piece[k]) k = fail[k - 1];
    if (piece[i] === piece[k]) k++;
    fail[i] = k;
  }
  for (let i = from, k = 0; i < text.length; i++) {
    while (k > 0 && text[i] !== piece[k]) k = fail[k - 1];
    if (text[i] === piece[k]) k++;
    if (k === m) return i - m + 1;
  }
  return -1;
}
const reversed = (t) => {
  let r = '';
  for (let i = t.length - 1; i >= 0; i--) r += t[i];
  return r;
};
// (each piece in order: as early, then as late, as it can stand. Every
// search goes on from where the last one ended, in one direction, so each
// pass reads the line once and each piece once: linear in the two)
function placed(bare, pieces) {
  const n = pieces.length;
  const len = bare.length;
  if (n === 1 && pieces[0] !== bare) return null;
  const lo = new Int32Array(n);
  const hi = new Int32Array(n);
  let pos = 0;
  for (let k = 0; k < n; k++) {
    const p = pieces[k];
    const i = k === 0 ? (bare.startsWith(p) ? 0 : -1)
      : k === n - 1 ? (len - p.length >= pos && bare.endsWith(p) ? len - p.length : -1)
        : findFrom(bare, p, pos);
    if (i < 0) return null;
    lo[k] = i;
    pos = i + p.length;
  }
  const back = n > 2 ? reversed(bare) : '';
  pos = len;
  for (let k = n - 1; k >= 0; k--) {
    const p = pieces[k];
    const r = k === n - 1 || k === 0 || pos - p.length < 0 ? -1 : findFrom(back, reversed(p), len - pos);
    const i = k === n - 1 ? len - p.length
      : k === 0 ? 0
        : r < 0 ? -1 : len - r - p.length;
    if (i < 0 || i + p.length > pos) return null;
    hi[k] = i;
    pos = i;
  }
  const sure = new Int32Array(len + 1);
  const may = new Int32Array(len + 1);
  for (let k = 0; k < n; k++) {
    const end = pieces[k].length;
    if (hi[k] < lo[k] + end) { sure[hi[k]]++; sure[lo[k] + end]--; }
    if (end > 0) { may[lo[k]]++; may[hi[k] + end]--; }
  }
  for (let c = 1; c <= len; c++) { sure[c] += sure[c - 1]; may[c] += may[c - 1]; }
  return {sure, may};
}
// the line read, its masked form, the line as written masked -> the place in
// the line read where the stretch the masked form shows, holding the first
// character it may show and the line as written doesn't surely show, starts;
// or -1
function hiddenAt(line, text, asWritten) {
  // (the bare line, and each of its characters' place in the line read)
  let bare = '';
  const keep = [];
  const stripped = line.replace(ZERO_WIDTH_ANY, (m) => '\u0000'.repeat(m.length));
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === '\u0000' || /\s/.test(ch)) continue;
    bare += ch;
    keep.push(i);
  }
  const bareOf = (t) => t.replace(ZERO_WIDTH_ANY, '').replace(BLANK, '');
  const first = placed(bare, bareOf(text.replace(OWN_TAG, '\u0000')).split('\u0000'));
  if (first === null) return 0;
  const second = placed(bare, bareOf(asWritten.replace(OWN_TAG, '\u0000')).split('\u0000'));
  // (each place in the line read, its character's in the bare line, or -1)
  const back = new Int32Array(line.length).fill(-1);
  for (let c = 0; c < keep.length; c++) back[keep[c]] = c;
  for (let c = 0; c < bare.length; c++) {
    if (first.may[c] > 0 && (second === null || second.sure[c] === 0)) {
      // (back to the start of what the first reading shows there: a space or
      // a tag ends it)
      let j = keep[c];
      while (j > 0 && !/\s/.test(line[j - 1]) && (back[j - 1] === -1 || first.may[back[j - 1]] > 0)) j--;
      return j;
    }
  }
  return -1;
}
function netted(raw, line, text, found, counts) {
  // (a line too long to read as written was left out whole, and a line with
  // no counterpart has none: nothing shows)
  const whole = raw !== null && omitted(raw) === raw ? maskLine(raw, tally()) : '';
  // (what the line as written shows past its cut is hidden there too: the cut
  // stands as a tag, a tag the cut splits is left out with it)
  const asWritten = whole.length > LINE_MAX
    ? `${cutTo(whole, LINE_MAX).slice(0, -1).replace(/<[A-Za-z]*$/, '')}<secret>` : whole;
  for (let round = 0; round < 3; round++) {
    const at = hiddenAt(line, text, asWritten);
    if (at === -1) break;
    found = tally();
    if (at === 0 || round === 2) {
      found.secret++;
      text = '<secret>';
      break;
    }
    text = maskFrom(line, at, found);
  }
  for (const t of TYPES) counts[t] += found[t];
  return text;
}
function redactLines(lines) {
  const counts = Object.fromEntries(TYPES.map((t) => [t, 0]));
  // (each line's split names, recorded by visibleText, and each kept line's
  // own lines, from maskKeyBlocks: a line a key block changed, where one of
  // its own lines held a split name, is masked from that place or the
  // block's tag, whichever comes first, to its end)
  const splits = lines.map(() => []);
  const visible = lines.map((line, i) => visibleText(line, splits[i]));
  // Private key blocks are found on the full lines, before a long line is
  // omitted: a BEGIN or END marker on a line over IN_MAX still opens or
  // closes its block, so the body after a long BEGIN line never passes (the
  // reviewer's high, 1). The markers' patterns are bounded, so this is linear.
  const src = [];
  const held = lines.map((line, i) => line !== visible[i]);
  // (where a line held a run, the lines as written are read as well, key
  // blocks and all: each kept line's counterpart is the one from the same
  // lines; with none, nothing counts as shown, whether or not the kept
  // line's own lines held a run)
  const asWritten = new Map();
  const anyHeld = held.includes(true);
  const kept = maskKeyBlocks(visible, counts, src, anyHeld ? lines : null);
  if (anyHeld) {
    const rawSrc = [];
    maskKeyBlocks(lines, tally(), rawSrc).forEach((t, r) => asWritten.set(rawSrc[r].join(','), t));
  }
  const masked = kept.map((whole, k) => {
    const line = omitted(whole);
    const from = src[k];
    const split = from.some((i) => splits[i].length > 0);
    const twin = anyHeld ? asWritten.get(from.join(',')) : undefined;
    const alone = anyHeld && twin === undefined;
    if (line !== whole || (!alone && !from.some((i) => held[i]))) return cutLine(maskLine(line, counts));
    const found = tally();
    let text;
    if (!split) text = maskLine(line, found);
    else if (from.length === 1 && line === visible[from[0]]) text = maskSplit(line, splits[from[0]], found);
    else {
      const tag = line.indexOf(KEY_TAG);
      const first = splits[from[0]].length > 0 ? splits[from[0]][0] : line.length;
      text = maskFrom(line, Math.min(first, tag === -1 ? line.length : tag), found);
    }
    return cutLine(netted(twin === undefined ? null : twin, line, text, found, counts));
  });
  return {lines: masked, counts};
}

// (KEY_BEGIN and KEY_END for ch-step-log-clean, which must find the same
// markers when it shortens a long line: its tests compare them)
// (for ch-step-log-clean: text that ends in a secret's name, or Bearer,
// Basic or pwd -- what a value follows. Where an invisible character stood between
// such a name and its value, ch-step-log-clean keeps a space, so the value
// is masked as this module's rules expect; its copy is held to this one by
// a test)
const NAME_END = new RegExp(`(?<![A-Za-z0-9_])(?:${SECRET_NAME}|bearer|basic|pwd)$`, 'i');
module.exports = {redactLines, TYPES, LINE_MAX, IN_MAX, cutTo, omitted, KEY_BEGIN, KEY_END, NAME_END,
  // (the scans rewritten to run in linear time, and what they read: for
  // test/scan-equivalence.test.js, which holds each against the plain form
  // it replaced)
  scans: {luhn, luhnAppend, maskCards, maskUrlAuth, maskUrlEncodedAuth, midToken, tokenTail, visibleText, ZERO_WIDTH, FILLER, GAP_WORD, TOKEN_HEAD, nameEnds, findFrom, reversed, placed, HEADER, trailingRun, trailingSpace, valueEnds}};
