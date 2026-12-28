import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const base = mkdtempSync(path.join(process.env.RUNNER_TEMP ?? tmpdir(), 'plugin-trial-'));
const config = path.join(base, 'claude-config');
mkdirSync(config);
const env = { ...process.env, CLAUDE_CONFIG_DIR: config };
const said = (command, args) => {
    const done = spawnSync(command, args, { encoding: 'utf8', env, timeout: 120000 });
    return { code: done.status, text: `${done.stdout ?? ''}${done.stderr ?? ''}${done.error ?? ''}`.trim() };
};

const archives = path.join(import.meta.dirname, 'trial');
const names = ['trial-modes', 'trial-plain'];
const market = path.join(base, 'market');
mkdirSync(path.join(market, '.claude-plugin'), { recursive: true });
writeFileSync(
    path.join(market, '.claude-plugin', 'marketplace.json'),
    JSON.stringify({
        name: 'trial',
        owner: { name: 'trial' },
        plugins: names.map((name) => ({
            name,
            description: 'trial',
            source: {
                source: 'archive',
                url: `https://raw.githubusercontent.com/${process.env.GITHUB_REPOSITORY}/${process.env.GITHUB_SHA}/.github/mac-linux/trial/${name}.zip`,
                sha256: createHash('sha256').update(readFileSync(path.join(archives, `${name}.zip`))).digest('hex'),
            },
        })),
    }),
);

console.log(process.platform, process.arch, said('claude', ['--version']).text);
console.log('add:', JSON.stringify(said('claude', ['plugin', 'marketplace', 'add', market])));
for (const name of names) {
    console.log(`install ${name}:`, JSON.stringify(said('claude', ['plugin', 'install', `${name}@trial`])));
}

function* filesUnder(folder) {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
        const full = path.join(folder, entry.name);
        if (entry.isDirectory()) yield* filesUnder(full);
        else yield full;
    }
}
let found = 0;
for (const file of filesUnder(config)) {
    if (path.basename(file) !== 'program') continue;
    found += 1;
    const mode = (statSync(file).mode & 0o7777).toString(8);
    const direct = said(file, []);
    const throughShell = said('/bin/sh', [file]);
    const marks = process.platform === 'darwin' ? ` marks: ${JSON.stringify(said('xattr', [file]).text)}` : '';
    console.log(`${path.relative(config, file)} mode ${mode} · started directly: ${direct.code} ${JSON.stringify(direct.text)} · through sh: ${throughShell.code} ${JSON.stringify(throughShell.text)}${marks}`);
}
console.log(`programs found: ${found}`);
process.exit(found === names.length ? 0 : 1);
