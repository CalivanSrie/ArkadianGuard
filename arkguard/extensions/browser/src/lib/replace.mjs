const CATEGORIES = new Set(["secret", "pii", "environment"]);
const SEVERITIES = new Set(["low", "medium", "high", "critical"]);
const SEVERITY_ORDER = ["critical", "high", "medium", "low"];
export const PLACEHOLDER_RULES = Object.freeze(new Set([
  "secret-assignment", "secret-label", "private-key-block", "license-key", "private-key-unterminated",
  "aws-access-key-id", "github-token", "github-fine-grained-token", "gitlab-token", "slack-token", "slack-webhook",
  "discord-webhook", "telegram-bot-token", "stripe-key", "google-api-key", "anthropic-api-key", "openai-style-api-key",
  "huggingface-token", "npm-token", "pypi-token", "sendgrid-key", "azure-storage-key", "url-credentials",
  "authorization-header", "authorization-value", "jwt", "assigned-secret", "thai-national-id", "payment-card",
  "bank-account", "email-address", "thai-phone-number", "ip-address", "ipv6-address", "ipv6-short", "home-directory",
  "computer-name", "hostname", "username-label",
]));

export class FindingError extends Error {
  constructor(message) {
    super(message);
    this.name = "FindingError";
  }
}

export function checkFindings(text, findings) {
  if (!Array.isArray(findings)) {
    throw new FindingError("the findings are not a list");
  }
  for (const finding of findings) {
    const { rule_id: rule, category, severity, start, end } = finding ?? {};
    if (
      typeof rule !== "string" ||
      !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(rule) ||
      !CATEGORIES.has(category) ||
      !SEVERITIES.has(severity) ||
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(end) ||
      start < 0 ||
      end <= start ||
      end > text.length
    ) {
      throw new FindingError("a finding does not fit the text");
    }
  }
  return findings;
}

export function summarizeKinds(findings) {
  const byRule = new Map();
  for (const finding of findings) {
    const known = byRule.get(finding.rule_id);
    if (known) {
      known.count += 1;
      if (SEVERITY_ORDER.indexOf(finding.severity) < SEVERITY_ORDER.indexOf(known.severity)) {
        known.severity = finding.severity;
      }
    } else {
      byRule.set(finding.rule_id, {
        rule: finding.rule_id,
        category: finding.category,
        severity: finding.severity,
        count: 1,
      });
    }
  }
  return [...byRule.values()].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.rule.localeCompare(b.rule),
  );
}

export function placeholder(rule, number) {
  return `[[ARKGUARD:${rule}:${number}]]`;
}

const TOKEN = /\[\[ARKGUARD:([a-z0-9]+(?:-[a-z0-9]+)*):([0-9]+)\]\]/g;
const OWN_NUMBER = /^[1-9][0-9]{0,3}$/;

function ownTokens(text) {
  return [...text.matchAll(TOKEN)]
    .filter(([, rule, number]) => PLACEHOLDER_RULES.has(rule) && OWN_NUMBER.test(number))
    .map((match) => ({ start: match.index, end: match.index + match[0].length }));
}

const KNOWN_KINDS = [...PLACEHOLDER_RULES].sort((a, b) => b.length - a.length).join("|");
const MARKER = new RegExp(`\\[{0,3}ARKGUARD[ \\t]{0,3}:[ \\t]{0,3}(?:${KNOWN_KINDS}|[a-z0-9-]{0,40})[ \\t]{0,3}(?::[ \\t]{0,3}(?:[0-9]{1,8}[ \\t]{0,3}(?=\\])|[0-9]{1,4}(?=[^0-9.,-])|[0-9]?))?\\]{0,3}`, "gi");

function markers(text, own) {
  const out = [...own];
  let next = 0;
  for (const match of text.matchAll(MARKER)) {
    const start = match.index;
    const end = start + match[0].length;
    while (next < own.length && own[next].end <= start) {
      next += 1;
    }
    if (next === own.length || own[next].start >= end) {
      out.push({ start, end });
    }
  }
  return out.sort((a, b) => a.start - b.start);
}

const LETTERS = "k7Qm2Rw9";
const asWord = (length) => LETTERS.repeat(Math.ceil(length / LETTERS.length)).slice(0, length);
const asGap = (length) => ` ${"]".repeat(length - 2)} `;

function filled(text, tokens, fill) {
  const parts = [];
  let position = 0;
  for (const { start, end } of tokens) {
    parts.push(text.slice(position, start), fill(end - start));
    position = end;
  }
  return parts.join("") + text.slice(position);
}

export function fillPlaceholders(text) {
  const own = ownTokens(text);
  const all = markers(text, own);
  if (all.length === 0) {
    return [];
  }
  const gaps = filled(text, all, asGap);
  return own.length === 0 ? [gaps] : [filled(text, own, asWord), gaps];
}

const inside = (at, token) => at > token.start && at < token.end;

function describesOwnToken(text, finding, tokens) {
  if (finding.rule_id === "email-address") {
    return tokens.some((token) => token.start === finding.start && text[token.end] === "@");
  }
  if (finding.rule_id === "url-credentials") {
    return tokens.some((token) => token.end === finding.end && token.start > finding.start && text.slice(finding.start, token.start).indexOf(":") === token.start - finding.start - 1);
  }
  return false;
}

function aroundTokens(finding, tokens) {
  const first = tokens.find((token) => inside(finding.start, token));
  const last = tokens.find((token) => inside(finding.end, token));
  return { ...finding, start: first?.start ?? finding.start, end: last?.end ?? finding.end };
}

function uncovered(finding, known) {
  let pieces = [finding];
  for (const { start, end } of known) {
    pieces = pieces.flatMap((piece) => {
      if (end <= piece.start || start >= piece.end) {
        return [piece];
      }
      return [{ ...piece, end: start }, { ...piece, start: end }].filter((part) => part.start < part.end);
    });
  }
  return pieces;
}

function namesNoSecret(text, piece, finding) {
  return (
    (piece.rule_id === "email-address" && piece.start > finding.start && text[piece.start] === "@") ||
    (piece.rule_id === "url-credentials" && piece.end < finding.end && text.slice(piece.start, piece.end).indexOf(":") === piece.end - piece.start - 1)
  );
}

export function findingsBesidePlaceholders(text, plain, besides) {
  const own = ownTokens(text);
  const all = markers(text, own);
  const real = (findings, tokens) => withoutPlaceholders(text, findings, tokens).filter((finding) => !describesOwnToken(text, finding, tokens));
  const kept = real(plain.filter((finding) => !own.some((token) => inside(finding.start, token) || inside(finding.end, token))), own);
  for (const findings of besides) {
    for (const finding of real(findings.map((item) => aroundTokens(item, all)), all)) {
      const pieces = uncovered(finding, kept).filter((piece) => !namesNoSecret(text, piece, finding));
      kept.push(...withoutPlaceholders(text, pieces, all));
    }
  }
  return kept;
}

export function widen(findings, edits, again) {
  let shift = 0;
  const marks = edits.map(({ start, end, token }) => {
    const at = start + shift;
    shift += token.length - (end - start);
    return { at, until: at + token.length, start, end };
  });
  const original = (at, side) => {
    let moved = 0;
    for (const mark of marks) {
      if (at <= mark.at) {
        break;
      }
      if (at < mark.until) {
        return mark[side];
      }
      moved = mark.end - mark.until;
    }
    return at + moved;
  };
  const wide = again.map((finding) => ({ ...finding, start: original(finding.start, "start"), end: original(finding.end, "end") }));
  const outside = findings.filter((finding) => !wide.some((item) => finding.start < item.end && item.start < finding.end));
  return [...outside, ...wide];
}

function withoutPlaceholders(text, findings, tokens) {
  return findings.filter((finding) => {
    let position = finding.start;
    let left = "";
    for (const token of tokens) {
      if (token.end <= position || token.start >= finding.end) {
        continue;
      }
      left += text.slice(position, Math.max(position, token.start));
      position = token.end;
    }
    left += text.slice(Math.min(position, finding.end), finding.end);
    const seen = left.replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, "");
    return position === finding.start ? seen.trim() !== "" : /[^\s"'`.,;:()<>]/u.test(seen);
  });
}

function takenNumbers(text) {
  return new Set([...text.matchAll(TOKEN)].map(([, rule, number]) => `${rule}:${Number(number)}`));
}

export function buildRedacted(text, findings, rules) {
  checkFindings(text, findings);
  const taken = takenNumbers(text);
  const chosen = new Set(rules);
  const sorted = findings
    .filter((finding) => chosen.has(finding.rule_id))
    .sort((a, b) => a.start - b.start || a.end - b.end);
  const numbers = new Map();
  const next = new Map();
  const counts = new Map();
  const parts = [];
  const edits = [];
  let position = 0;
  for (const finding of sorted) {
    if (finding.start < position) {
      if (finding.end > position) {
        throw new FindingError("two findings partly overlap");
      }
      continue;
    }
    const value = text.slice(finding.start, finding.end);
    const key = `${finding.rule_id}\u0000${value}`;
    let number = numbers.get(key);
    if (number === undefined) {
      number = (next.get(finding.rule_id) ?? 0) + 1;
      while (taken.has(`${finding.rule_id}:${number}`)) {
        number += 1;
      }
      next.set(finding.rule_id, number);
      numbers.set(key, number);
    }
    const token = placeholder(finding.rule_id, number);
    parts.push(text.slice(position, finding.start), token);
    edits.push({ start: finding.start, end: finding.end, token });
    counts.set(finding.rule_id, (counts.get(finding.rule_id) ?? 0) + 1);
    position = finding.end;
  }
  parts.push(text.slice(position));
  const replaced = [...counts.entries()].map(([rule, count]) => ({ rule, count }));
  return { text: parts.join(""), replaced, edits };
}
