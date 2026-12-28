import { crc32, inflateRawSync } from "node:zlib";

const LOCAL = 0x04034b50;
const CENTRAL = 0x02014b50;
const END = 0x06054b50;
const END_LENGTH = 22;
const UTF8 = 0x800;
const TRAILING = 8;
const TRAILING_LENGTH = 16;
const STORED = 0;
const DEFLATE = 8;

const damaged = (why) => new Error(`the package is damaged: ${why}`);

export function unzip(bytes) {
  const end = bytes.length - END_LENGTH;
  if (end < 0 || bytes.readUInt32LE(end) !== END) {
    throw damaged("its list of files was not found at the end");
  }
  const files = new Map();
  const list = bytes.readUInt32LE(end + 16);
  let at = list;
  let next = 0;
  for (let left = bytes.readUInt16LE(end + 10); left > 0; left -= 1) {
    if (at + 46 > end || bytes.readUInt32LE(at) !== CENTRAL) {
      throw damaged("its list of files cannot be read");
    }
    const flags = bytes.readUInt16LE(at + 8);
    const method = bytes.readUInt16LE(at + 10);
    const crc = bytes.readUInt32LE(at + 16);
    const packed = bytes.readUInt32LE(at + 20);
    const size = bytes.readUInt32LE(at + 24);
    const length = bytes.readUInt16LE(at + 28);
    const local = bytes.readUInt32LE(at + 42);
    const name = bytes.toString("utf8", at + 46, at + 46 + length);
    if (local !== next || local + 30 > list || bytes.readUInt32LE(local) !== LOCAL || files.has(name)) {
      throw damaged(`${name} is not where the list says, or is in it twice`);
    }
    if (bytes.readUInt16LE(local + 26) !== length || bytes.toString("utf8", local + 30, local + 30 + length) !== name) {
      throw damaged(`${name} has another name inside`);
    }
    const start = local + 30 + length + bytes.readUInt16LE(local + 28);
    const raw = bytes.subarray(start, start + packed);
    if ((flags & ~(UTF8 | TRAILING)) !== 0 || bytes.readUInt16LE(local + 6) !== flags || bytes.readUInt16LE(local + 8) !== method || bytes.readUInt16LE(at + 30) !== 0 || bytes.readUInt16LE(local + 28) !== 0) {
      throw damaged(`${name} is described in two ways, or in an unknown one`);
    }
    if (method !== STORED && method !== DEFLATE) {
      throw damaged(`${name} is packed in an unknown way`);
    }
    const body = method === STORED ? Buffer.from(raw) : inflateRawSync(raw);
    if (body.length !== size || crc32(body) !== crc) {
      throw damaged(`${name} does not match its own check value`);
    }
    next = start + packed + ((flags & TRAILING) === 0 ? 0 : TRAILING_LENGTH);
    files.set(name, body);
    at += 46 + length + bytes.readUInt16LE(at + 30) + bytes.readUInt16LE(at + 32);
  }
  if (next !== list || at !== end) {
    throw damaged("it holds data that its list does not name");
  }
  return files;
}
