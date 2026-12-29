import { homedir, hostname } from "node:os";

const SEPARATOR = String.raw`(?:[\\/]{1,16}|\\{1,4}(?:u00|x)(?:5c|2f)|%(?:25)?(?:5c|2f)|&#(?:92|47|x5c|x2f);)`;
const COLON = String.raw`(?:[:|$]|%(?:25)?3a|\\{1,4}(?:u00|x)3a|&#(?:58|x3a);)`;
const SPACE = String.raw`(?:[ +]|%(?:25)?20)`;
const HOMES = `(?:users|home|documents${SPACE}and${SPACE}settings|docume~[0-9])`;
const NAME = String.raw`[.!#&(+=@^~-]{0,8}(?:[a-z0-9_\u0080-\uffff]|%(?:25)?[2-9a-f][0-9a-f])[^\\/\u0000-\u0020"'<>|:*?]*`;
const USER_FOLDER = new RegExp(`(?:${SEPARATOR}|(?<![a-z0-9])[a-z]${COLON})${HOMES}${SEPARATOR}${NAME}`, "gi");
const SHOWN = 80;

function readings(bytes) {
  const buffer = Buffer.from(bytes);
  const wide = [0, 1].map((start) => Buffer.from(buffer.subarray(start, start + 2 * Math.floor((buffer.length - start) / 2))));
  return [buffer.toString("latin1"), ...wide.map((half) => half.toString("utf16le")), ...wide.map((half) => half.swap16().toString("utf16le"))];
}

const literal = (text) => text.replace(/[^a-z0-9]/gi, (char) => (char.charCodeAt(0) < 128 ? `\\${char}` : char));

function anySpelling(part) {
  const forms = new Set([part, encodeURIComponent(part), Buffer.from(part, "utf8").toString("latin1")]);
  return `(?:${[...forms].map(literal).join("|")})`;
}

export function folderPattern(folder) {
  const parts = folder.split(/[\\/]+/).filter((part) => part !== "");
  const drive = /^[a-z]:$/i.test(parts[0] ?? "") ? parts.shift()[0] : null;
  if (parts.length === 0) {
    return null;
  }
  const start = drive === null ? SEPARATOR : `(?<![a-z0-9])${drive}${COLON}?${SEPARATOR}`;
  return new RegExp(`${start}${parts.map(anySpelling).join(SEPARATOR)}(?![a-z0-9_-])`, "i");
}

export function namePattern(name) {
  return name.length < 3 ? null : new RegExp(`(?<![a-z0-9])${literal(name)}(?![a-z0-9])`, "i");
}

function computerPattern(name, known) {
  const pattern = namePattern(name);
  if (pattern === null || known === undefined) {
    return pattern;
  }
  const whole = new RegExp(`(?<![^\\s"'\`])(?:${[known].flat().map(literal).join("|")})(?![^\\s"'\`])`, "g");
  return { exec: (text) => pattern.exec(text.replace(whole, " ")) };
}

export function patternsOfThisComputer(repo, { computer = hostname(), known } = {}) {
  return [folderPattern(repo), folderPattern(homedir()), computerPattern(computer, known)].filter((pattern) => pattern !== null);
}

export function localData(bytes, patterns = [], allowed = []) {
  for (const text of readings(bytes)) {
    for (const [found] of text.matchAll(USER_FOLDER)) {
      if (!allowed.includes(found)) {
        return found.slice(0, SHOWN);
      }
    }
    for (const pattern of patterns) {
      const match = pattern.exec(text);
      if (match !== null) {
        return match[0].slice(0, SHOWN);
      }
    }
  }
  return null;
}
