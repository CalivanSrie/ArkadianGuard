import { readFileSync } from 'node:fs';

const [log, list] = process.argv.slice(2);
const text = readFileSync(log, 'utf8').replace(/\x1b\[[0-9;]*m/g, '');
const named = (word) => new Set([...text.matchAll(new RegExp(`^test (\\S+) \\.\\.\\. ${word}`, 'gm'))].map((m) => m[1]));
const failed = named('FAILED');
const passed = named('ok');
const here = process.platform === 'darwin' ? 'macos' : 'linux';
const known = new Set(
    readFileSync(list, 'utf8')
        .split(/\r?\n/)
        .map((line) => line.trim().split(' '))
        .filter(([name, only]) => name && (!only || only === here))
        .map(([name]) => name),
);
const results = [...text.matchAll(/^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed/gm)];
const counted = results.reduce((sum, m) => sum + Number(m[2]), 0);
const problems = [
    ...[...failed].filter((t) => !known.has(t)).map((t) => `fails and is not known to need Windows: ${t}`),
    ...[...known].filter((t) => passed.has(t) && !failed.has(t)).map((t) => `passes now, take it off the list: ${t}`),
];
if (passed.size < 700) problems.push(`only ${passed.size} tests passed`);
if (counted !== failed.size) problems.push(`${counted} failures were counted but ${failed.size} were named`);
if (/^error: could not compile/m.test(text)) problems.push('something did not compile');
console.log(`${passed.size} passed, ${failed.size} failed, ${known.size} are known to need Windows, ${results.length} test programs ran`);
for (const problem of problems) console.log(problem);
process.exit(problems.length > 0 ? 1 : 0);
