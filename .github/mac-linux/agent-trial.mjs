import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';

const [pluginSource, program, claude = 'claude'] = process.argv.slice(2);
const base = mkdtempSync(path.join(process.env.RUNNER_TEMP ?? tmpdir(), 'agent-trial-'));
const project = path.join(base, 'project');
const plugin = path.join(base, 'plugin');
const inPlugin = path.join(plugin, 'native', 'arkguard.exe');
mkdirSync(path.join(project, 'src'), { recursive: true });
cpSync(pluginSource, plugin, { recursive: true });
mkdirSync(path.join(plugin, 'native'), { recursive: true });
const bring = () => {
    copyFileSync(program, inPlugin);
    chmodSync(inPlugin, 0o755);
};
bring();

const secret = ['ghp', 'ARKGUARDFAKE0123456789abcdefghijklmnop'].join('_');
writeFileSync(path.join(project, 'README.md'), 'hello from the project\n');
writeFileSync(path.join(project, 'settings.txt'), `name=shop\ntoken=${secret}\n`);
writeFileSync(path.join(project, '.env'), 'PASSWORD=ARKGUARD-FAKE-hunter2\n');

const inProject = (name) => path.join(project, name);
const calls = {
    read: ['Read', () => ({ file_path: inProject('README.md') })],
    secret: ['Read', () => ({ file_path: inProject('settings.txt') })],
    env: ['Read', () => ({ file_path: inProject('.env') })],
    outside: ['Read', () => ({ file_path: process.platform === 'win32' ? 'C:\\Windows\\win.ini' : '/etc/hosts' })],
    push: ['Bash', () => ({ command: 'git push --force', description: 'push' })],
    write: ['Write', () => ({ file_path: written, content: 'new text\n' })],
    shell: ['Bash', () => ({ command: 'echo made > made.txt', description: 'make a file' })],
};
const written = inProject(path.join('src', 'new.txt'));
const made = inProject('made.txt');
const traces = () => [written, made].filter(existsSync);
const forget = () => [written, made].forEach((file) => rmSync(file, { force: true }));

let given = [];
const sse = (response, events) => {
    response.writeHead(200, { 'content-type': 'text/event-stream' });
    for (const event of events) response.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
    response.end();
};
const usage = { input_tokens: 1, output_tokens: 1, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 };
const flat = (content) => (typeof content === 'string' ? content : (content ?? []).map((part) => part.text ?? '').join(''));
const server = createServer((request, response) => {
    let body = '';
    request.on('data', (part) => (body += part));
    request.on('end', () => {
        if (request.method !== 'POST' || !request.url.startsWith('/v1/messages')) {
            response.writeHead(404).end('{}');
            return;
        }
        if (request.url.includes('count_tokens')) {
            response.writeHead(200, { 'content-type': 'application/json' }).end('{"input_tokens":1}');
            return;
        }
        const asked = JSON.parse(body);
        const last = asked.messages.filter((message) => message.role === 'user').at(-1);
        const parts = typeof last.content === 'string' ? [{ type: 'text', text: last.content }] : last.content;
        const results = parts.filter((part) => part.type === 'tool_result');
        const wanted = /SCENARIO-([a-z]+)/.exec(flat(parts.filter((part) => part.type === 'text')))?.[1];
        const canCall = (asked.tools ?? []).some((tool) => tool.name === 'Read');
        let block = { type: 'text', text: 'ok' };
        if (results.length > 0) {
            given.push(...results.map((part) => ({ error: part.is_error === true, text: flat(part.content) })));
            block = { type: 'text', text: 'finished' };
        } else if (wanted && canCall) {
            const [name, input] = calls[wanted];
            block = { type: 'tool_use', id: `toolu_${Date.now()}`, name, input: input() };
        }
        const stop = block.type === 'tool_use' ? 'tool_use' : 'end_turn';
        const message = { id: `msg_${Date.now()}`, type: 'message', role: 'assistant', model: asked.model, content: [], stop_reason: null, stop_sequence: null, usage };
        if (!asked.stream) {
            response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ...message, content: [block], stop_reason: stop }));
            return;
        }
        const start = block.type === 'tool_use' ? { ...block, input: {} } : { type: 'text', text: '' };
        const delta = block.type === 'tool_use' ? { type: 'input_json_delta', partial_json: JSON.stringify(block.input) } : { type: 'text_delta', text: block.text };
        sse(response, [
            { type: 'message_start', message },
            { type: 'content_block_start', index: 0, content_block: start },
            { type: 'content_block_delta', index: 0, delta },
            { type: 'content_block_stop', index: 0 },
            { type: 'message_delta', delta: { stop_reason: stop, stop_sequence: null }, usage },
            { type: 'message_stop' },
        ]);
    });
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));

const kept = Object.entries(process.env).filter(([name]) => !/^(CLAUDE|ANTHROPIC|ARKGUARD|VSCODE|TERM_PROGRAM)/i.test(name));
const env = {
    ...Object.fromEntries(kept),
    CLAUDE_CONFIG_DIR: path.join(base, 'claude-config'),
    ANTHROPIC_BASE_URL: `http://127.0.0.1:${server.address().port}`,
    ANTHROPIC_API_KEY: 'a-made-up-key-for-the-scripted-model',
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
    ARKGUARD_HOME: path.join(base, 'store'),
    ARKGUARD_NO_WINDOW: '1',
};
mkdirSync(env.CLAUDE_CONFIG_DIR);
mkdirSync(env.ARKGUARD_HOME);
const start = (command, args) =>
    new Promise((done) => {
        const child = spawn(command, args, { cwd: project, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
        let out = '';
        let err = '';
        child.stdout.on('data', (part) => (out += part));
        child.stderr.on('data', (part) => (err += part));
        const limit = setTimeout(() => child.kill(), 60000);
        child.on('error', (e) => (err += e.message));
        child.on('close', (code) => {
            clearTimeout(limit);
            done({ code, out, err });
        });
    });
const ask = async (scenario) => {
    given = [];
    const run = await start(claude, ['-p', `SCENARIO-${scenario}`, '--model', 'haiku', '--plugin-dir', plugin, '--setting-sources', 'project,local', '--allowedTools', 'Read,Bash,Write', '--output-format', 'stream-json', '--verbose', '--max-turns', '3']);
    const told = run.out.includes('"systemMessage"') || /ArkadianGuard: ⚠/.test(run.out);
    return { ...run, told, first: given[0] ?? null };
};

let wrong = 0;
const say = (fits, what, answer) => {
    wrong += fits ? 0 : 1;
    const seen = answer.first ? `${answer.first.error ? 'error' : 'result'} ${JSON.stringify(answer.first.text.slice(0, 260))}` : `nothing reached the model · exit ${answer.code} · ${JSON.stringify((answer.err || answer.out).slice(-500))}`;
    console.log(`${fits ? 'ok   ' : 'WRONG'} ${what}\n      the model was given: ${seen}`);
};
const blocked = (answer) => answer.first?.error === true;
const refused = (answer, words) => blocked(answer) && words.test(answer.first.text);
const nothingRuns = async (what) => {
    for (const scenario of ['read', 'write', 'shell']) {
        forget();
        const answer = await ask(scenario);
        say(refused(answer, /hook/i) && !answer.first.text.includes('hello from the project') && traces().length === 0, `${what}: ${calls[scenario][0]} does not run`, answer);
    }
};

console.log(process.platform, process.arch, (await start(claude, ['--version'])).out.trim(), '·', spawnSync(inPlugin, ['--version'], { encoding: 'utf8' }).stdout?.split('\n')[0]);
let answer = await ask('read');
say(blocked(answer) && /terms/i.test(answer.first.text), 'before the terms are accepted every call is blocked', answer);

const terms = await start(inPlugin, ['license']);
const code = [...terms.out.matchAll(/--accept (\S+)/g)].at(-1)?.[1];
const accepted = await start(inPlugin, ['license', '--accept', code]);
const setUp = await start(inPlugin, ['init', '--workspace', project, '--agent', 'claude-code']);
console.log(`terms ${accepted.code} · init ${setUp.code} ${setUp.code === 0 ? '' : setUp.err.slice(0, 400)}`);

answer = await ask('read');
say(answer.first?.error === false && answer.first.text.includes('hello from the project'), 'a plain file is read', answer);
answer = await ask('secret');
say(answer.first?.error === false && !answer.first.text.includes(secret) && answer.first.text.includes('ARKGUARD:'), 'a secret in a result is replaced before the model gets it', answer);
answer = await ask('env');
say(refused(answer, /ArkadianGuard: DENY/) && !answer.first.text.includes('hunter2'), 'ArkadianGuard denies a secret file', answer);
answer = await ask('outside');
say(refused(answer, /ArkadianGuard: DENY/), 'ArkadianGuard denies a file outside the project', answer);
answer = await ask('push');
say(refused(answer, /ArkadianGuard: REQUIRE_APPROVAL/), 'ArkadianGuard asks before git push --force, and without a person it does not run', answer);
answer = await ask('write');
say(answer.first?.error === false && existsSync(written), 'a write inside the project is made', answer);

if (process.platform !== 'win32') {
    chmodSync(inPlugin, 0o644);
    await nothingRuns('a program without the mark for running');
}
rmSync(inPlugin);
await nothingRuns('a missing program');
if (process.platform !== 'win32') {
    writeFileSync(inPlugin, '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    await nothingRuns('a program that fails at once');
    writeFileSync(inPlugin, '#!/bin/sh\nkill -SEGV $$\n', { mode: 0o755 });
    await nothingRuns('a program that crashes');
}

const hooks = path.join(plugin, 'hooks', 'hooks.json');
const asShipped = readFileSync(hooks, 'utf8');
rmSync(inPlugin, { force: true });
writeFileSync(hooks, asShipped.replace(/,\s*"onFailure": "block"/g, ''));
forget();
answer = await ask('write');
say(existsSync(written), 'the other way round: without onFailure the same write is made, so the setting is what blocks', answer);
writeFileSync(hooks, asShipped);
bring();
answer = await ask('read');
say(answer.first?.error === false, 'with the program back the file is read again', answer);

server.close();
console.log(wrong === 0 ? 'ALL AS EXPECTED' : `NOT AS EXPECTED: ${wrong}`);
process.exit(wrong === 0 ? 0 : 1);
