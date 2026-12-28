"use strict";

const KINDS = "add,modify,delete,rename";
const WHOLE_FOLDER = [`**:${KINDS}`];
const QUOTES = ['"', "\u201C", "\u201D", "\u201E", "\u201F"];
const WHOLE_TEXT = "anywhere in this folder";

function entriesOf(text) {
  const entries = [];
  let entry = "";
  let quoted = false;
  for (const c of `${String(text ?? "")},`) {
    if (QUOTES.includes(c)) {
      quoted = !quoted;
    } else if (/[\r\n]/.test(c) || (!quoted && /[,;]/.test(c))) {
      entries.push(entry.trim());
      entry = "";
    } else {
      entry += c;
    }
  }
  return quoted ? undefined : entries.filter((e) => e !== "");
}

function normal(entry) {
  const slashed = entry.replace(/\\/g, "/");
  const place = slashed
    .split("/")
    .filter((part) => part !== "" && part !== ".")
    .join("/");
  return slashed.startsWith("./") && anyDepth(place) ? `./${place}` : place;
}

function problemOf(entry) {
  const slashed = entry.replace(/\\/g, "/");
  if (slashed.startsWith("/") || slashed.includes(":")) {
    return `"${entry}" is not a path inside this folder. Write it from the top of the folder, like src/app.js (Copy Relative Path gives this form)`;
  }
  if (slashed.split("/").includes("..")) {
    return `"${entry}" goes out of this folder. Only paths inside it count`;
  }
  if (/^[*?./]+$/.test(slashed)) {
    return `"${entry}" has no name in it. Name a file or folder, or go back and choose the whole folder`;
  }
  return undefined;
}

function hasWildcard(place) {
  return /[*?]/.test(place);
}

function anyDepth(place) {
  return hasWildcard(place) && !place.includes("/");
}

function globsOf(place) {
  const literal = (place.startsWith("./") ? place.slice(2) : place).replace(/[[\]{}]/g, (c) => `[${c}]`).replace(/\.{2,}/g, (dots) => "[.]".repeat(dots.length));
  const base = anyDepth(place) ? `**/${literal}` : literal;
  return base.endsWith("/**") ? [base] : [base, `${base}/**`];
}

function readPlaces(text) {
  const entries = entriesOf(text);
  if (entries === undefined) {
    return { problem: "A double quote is missing its pair" };
  }
  if (entries.length === 0) {
    return { problem: "Write at least one file or folder, like src or src/app.js" };
  }
  for (const entry of entries) {
    const problem = problemOf(entry);
    if (problem) {
      return { problem };
    }
  }
  const places = [...new Set(entries.map(normal))];
  return {
    globs: [...new Set(places.flatMap(globsOf))].map((g) => `${g}:${KINDS}`),
    text: `only in ${places.map((p) => (anyDepth(p) ? `${p} (in any folder)` : p)).join(", ")}`,
    named: places.filter((p) => !hasWildcard(p)),
  };
}

module.exports = { WHOLE_FOLDER, WHOLE_TEXT, readPlaces };
