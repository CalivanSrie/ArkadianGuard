import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { zip } from '../../arkguard/extensions/pack/zip.mjs';

const base = mkdtempSync(path.join(process.env.RUNNER_TEMP ?? tmpdir(), 'plugin-trial-'));
const config = path.join(base, 'claude-config');
mkdirSync(config);
const env = { ...process.env, CLAUDE_CONFIG_DIR: config };
const said = (command, args, options = {}) => {
    const done = spawnSync(command, args, { encoding: 'utf8', env, timeout: 120000, ...options });
    return { code: done.status, text: `${done.stdout ?? ''}${done.stderr ?? ''}${done.error ?? ''}`.trim() };
};
const program = '#!/bin/sh\necho started\n';
const manifest = (name) => JSON.stringify({ name, version: '0.0.1', description: 'A trial of file permissions' });

function withModes(name) {
    const root = path.join(base, `${name}-source`);
    const top = path.join(root, name);
    mkdirSync(path.join(top, '.claude-plugin'), { recursive: true });
    mkdirSync(path.join(top, 'native'));
    writeFileSync(path.join(top, '.claude-plugin', 'plugin.json'), manifest(name));
    writeFileSync(path.join(top, 'native', 'program'), program);
    chmodSync(path.join(top, 'native', 'program'), 0o755);
    const made = said('zip', ['-q', '-r', '../made.zip', name], { cwd: root });
    if (made.code !== 0) throw new Error(made.text);
    return readFileSync(path.join(base, 'made.zip'));
}

function withoutModes(name) {
    return zip([
        { name: `${name}/.claude-plugin/plugin.json`, bytes: Buffer.from(manifest(name)) },
        { name: `${name}/native/program`, bytes: Buffer.from(program) },
    ]);
}

const archives = { 'trial-modes': withModes('trial-modes'), 'trial-plain': withoutModes('trial-plain') };
const server = createServer((request, response) => {
    const bytes = archives[path.basename(request.url, '.zip')];
    response.writeHead(bytes ? 200 : 404).end(bytes);
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
const { port } = server.address();
const market = path.join(base, 'market');
mkdirSync(path.join(market, '.claude-plugin'), { recursive: true });
writeFileSync(
    path.join(market, '.claude-plugin', 'marketplace.json'),
    JSON.stringify({
        name: 'trial',
        owner: { name: 'trial' },
        plugins: Object.entries(archives).map(([name, bytes]) => ({
            name,
            description: 'trial',
            source: {
                source: 'archive',
                url: `http://127.0.0.1:${port}/${name}.zip`,
                sha256: createHash('sha256').update(bytes).digest('hex'),
            },
        })),
    }),
);

const claude = (args) =>
    new Promise((resolve) => {
        const child = spawn('claude', args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
        let text = '';
        for (const stream of [child.stdout, child.stderr]) stream.on('data', (part) => (text += part));
        const stop = setTimeout(() => child.kill(), 120000);
        child.on('close', (code) => {
            clearTimeout(stop);
            resolve({ code, text: text.trim() });
        });
    });

console.log(process.platform, process.arch, (await claude(['--version'])).text);
console.log('add:', JSON.stringify(await claude(['plugin', 'marketplace', 'add', market])));
for (const name of Object.keys(archives)) {
    console.log(`install ${name}:`, JSON.stringify(await claude(['plugin', 'install', `${name}@trial`])));
}
server.close();

function* filesUnder(folder) {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
        const full = path.join(folder, entry.name);
        if (entry.isDirectory()) yield* filesUnder(full);
        else yield full;
    }
}
for (const file of filesUnder(config)) {
    if (path.basename(file) !== 'program') continue;
    const mode = (statSync(file).mode & 0o7777).toString(8);
    const started = said(file, []);
    const marks = process.platform === 'darwin' ? ` marks: ${JSON.stringify(said('xattr', [file]).text)}` : '';
    console.log(`${path.relative(config, file)} mode ${mode} started ${started.code} ${JSON.stringify(started.text)}${marks}`);
}
