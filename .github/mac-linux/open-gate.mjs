import { readFileSync, writeFileSync } from 'node:fs';

const file = process.argv[2];
const gate = 'ops::platform_refusal(cfg!(windows))';
const text = readFileSync(file, 'utf8');
const at = text.indexOf(gate);
if (at < 0) throw new Error('the gate was not found');
writeFileSync(file, text.slice(0, at) + 'ops::platform_refusal(true)' + text.slice(at + gate.length));
console.log('the gate is open in this copy on the test machine only');
