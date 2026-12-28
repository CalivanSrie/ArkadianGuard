import { crc32, deflateRawSync } from "node:zlib";

const LOCAL = 0x04034b50;
const CENTRAL = 0x02014b50;
const END = 0x06054b50;
const VERSION = 20;
const UTF8 = 0x0800;
const DEFLATE = 8;
const FIXED_DATE = 0x0021;
const MADE_ON_UNIX = 3 << 8;
const ORDINARY_FILE = 0o100000;
const UNIX_MODES = new Set([0o644, 0o755]);
const MAX_ENTRIES = 0xffff;
const MAX_BYTES = 0xffffffff;

const MAX_NAME = 200;
const PLAIN_PART = /^[A-Za-z0-9._+[\]-]*[A-Za-z0-9_+[\]-]$/;
const DEVICE = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;

function checkName(name, seen, folders) {
  const parts = name.split("/");
  if (name.length > MAX_NAME || !parts.every((part) => PLAIN_PART.test(part) && !DEVICE.test(part))) {
    throw new Error(`${JSON.stringify(name)} is not a safe name inside a package`);
  }
  const key = name.toLowerCase();
  if (seen.has(key)) {
    throw new Error(`${name} is in the package twice`);
  }
  seen.add(key);
  for (let end = parts.length - 1; end > 0; end -= 1) {
    const folder = parts.slice(0, end).join("/");
    const spelled = folders.get(folder.toLowerCase());
    if (seen.has(folder.toLowerCase()) || (spelled !== undefined && spelled !== folder)) {
      throw new Error(`${folder} is not a safe name inside a package: it is used in two ways`);
    }
    folders.set(folder.toLowerCase(), folder);
  }
  if (folders.has(key)) {
    throw new Error(`${name} is not a safe name inside a package: it is used in two ways`);
  }
}

function header(signature, name, body, packed, mode) {
  const local = signature === LOCAL;
  const fields = Buffer.alloc(local ? 30 : 46);
  let at = fields.writeUInt32LE(signature, 0);
  if (!local) {
    at = fields.writeUInt16LE(mode === undefined ? VERSION : MADE_ON_UNIX | VERSION, at);
    fields.writeUInt32LE(mode === undefined ? 0 : (ORDINARY_FILE | mode) * 0x10000, 38);
  }
  at = fields.writeUInt16LE(VERSION, at);
  at = fields.writeUInt16LE(UTF8, at);
  at = fields.writeUInt16LE(DEFLATE, at);
  at = fields.writeUInt16LE(0, at);
  at = fields.writeUInt16LE(FIXED_DATE, at);
  at = fields.writeUInt32LE(crc32(body), at);
  at = fields.writeUInt32LE(packed.length, at);
  at = fields.writeUInt32LE(body.length, at);
  fields.writeUInt16LE(name.length, at);
  return fields;
}

export function zip(files) {
  if (files.length > MAX_ENTRIES) {
    throw new Error("too many files for one package");
  }
  const seen = new Set();
  const folders = new Map();
  const sorted = [...files].sort((a, b) => (a.name < b.name ? -1 : 1));
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const file of sorted) {
    checkName(file.name, seen, folders);
    if (file.mode !== undefined && !UNIX_MODES.has(file.mode)) {
      throw new Error(`${file.name} asks for permissions that no file of a package has`);
    }
    const name = Buffer.from(file.name, "utf8");
    const body = Buffer.from(file.bytes);
    const packed = deflateRawSync(body, { level: 9 });
    const central = header(CENTRAL, name, body, packed, file.mode);
    central.writeUInt32LE(offset, 42);
    locals.push(header(LOCAL, name, body, packed), name, packed);
    centrals.push(central, name);
    offset += 30 + name.length + packed.length;
  }
  const directory = Buffer.concat(centrals);
  if (offset + directory.length > MAX_BYTES) {
    throw new Error("the package is too large");
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(END, 0);
  end.writeUInt16LE(sorted.length, 8);
  end.writeUInt16LE(sorted.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}
