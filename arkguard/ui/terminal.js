'use strict';

import { $, el, clear, setEnabled, onClick } from './dom.js';
import { t } from './i18n/t.js';
import { ask, errorBox, warningsBox } from './common.js';
import { segmentsNode } from './pages/diff.js';

const POLL_MS = 150;
const MAX_LINES = 5000;
const MAX_HISTORY = 200;

const history = [];
let cursor = 0;
let draft = '';
let busy = false;
let runId = null;
let folderShown = '';
let ctxRef = null;

function out() {
  return $('term-out');
}

function trim() {
  const box = out();
  while (box.childElementCount > MAX_LINES) box.firstElementChild.remove();
}

function add(node) {
  if (!node) return null;
  const box = out();
  const stick = box.scrollTop + box.clientHeight >= box.scrollHeight - 8;
  box.append(node);
  trim();
  if (stick) box.scrollTop = box.scrollHeight;
  return node;
}

function note(text, cls = '') {
  return add(el('div', { class: `term-note ${cls}`.trim(), text }));
}

function lineNode(line) {
  return el('div', { class: 'term-line' }, [segmentsNode(line.segments)]);
}

function setPrompt(display) {
  if (typeof display === 'string' && display) folderShown = display;
  $('term-prompt').textContent = t('term.prompt', { folder: folderShown });
}

export function update(ctx) {
  ctxRef = ctx;
  const input = $('term-line');
  const stop = $('term-stop');
  let why = '';
  if (!ctx.licensed) why = t('why.need_license');
  else if (!ctx.workspace) why = t('why.need_workspace');
  else if (runId !== null) why = t('term.running');
  else if (busy) why = t('common.working');
  input.disabled = Boolean(why);
  if (why) input.dataset.why = why;
  else delete input.dataset.why;
  setEnabled(stop, runId !== null, t('term.not_running'));
}

export function reset(ctx) {
  runId = null;
  folderShown = '';
  clear(out());
  setPrompt(ctx.workspace ? ctx.workspace.display.split(/[\\/]/).pop() : '');
  update(ctx);
}

function isOpen() {
  return !$('terminal').hidden;
}

export async function toggle(ctx) {
  const panel = $('terminal');
  panel.hidden = !panel.hidden;
  if (panel.hidden) return;
  update(ctx);
  if (ctx.licensed && ctx.workspace && !folderShown) {
    try {
      const view = await ctx.call('terminal_poll', { from: 0 });
      setPrompt(view.display);
    } catch (err) {
      add(errorBox(err));
    }
  }
  $('term-line').focus();
}

async function follow(ctx, id) {
  let from = 0;
  const nodes = [];
  const flagged = { withheld: false, truncated: false };
  while (runId === id) {
    let view;
    try {
      view = await ctx.call('terminal_poll', { run: id, from });
    } catch (err) {
      add(errorBox(err));
      break;
    }
    const chunk = view.output;
    if (chunk) {
      for (const node of nodes.splice(chunk.start)) node.remove();
      for (const line of chunk.lines) nodes.push(add(lineNode(line)));
      from = chunk.start + chunk.lines.length;
      if (chunk.withheld && !flagged.withheld) {
        flagged.withheld = true;
        note(t('term.withheld'), 'red');
      }
      if (chunk.truncated && !flagged.truncated) {
        flagged.truncated = true;
        note(t('term.truncated'), 'yellow');
      }
    }
    add(warningsBox(view.warnings));
    if (!view.running) {
      const good = view.ending && view.ending.kind === 'exited' && view.ending.code === 0;
      note(t('term.ended', { text: view.ending_text || '' }), good ? 'muted' : 'red');
      break;
    }
    await new Promise((done) => { setTimeout(done, POLL_MS); });
  }
  if (runId === id) runId = null;
  update(ctx);
  if (isOpen()) $('term-line').focus();
}

function shownLine(view, line) {
  return Array.isArray(view.echo) && view.echo.length > 0
    ? view.echo.map((l) => segmentsNode(l.segments))
    : [el('span', { text: line })];
}

function echo(view, line) {
  const shown = el('span', {}, shownLine(view, line));
  add(el('div', { class: 'term-cmd' }, [el('span', { class: 'term-ps', text: `${t('term.prompt', { folder: folderShown })} ` }), shown]));
}

async function handle(ctx, view, line, quiet) {
  if (!quiet) echo(view, line);
  setPrompt(view.display);
  add(warningsBox(view.warnings));
  const step = view.step;
  if (!step) return;
  if (step.kind === 'clear') {
    clear(out());
  } else if (step.kind === 'pwd') {
    note(step.display);
  } else if (step.kind === 'denied') {
    note(t('term.denied', { rule: step.verdict.rule_id, reason: step.verdict.reason }), 'red');
  } else if (step.kind === 'ask') {
    const yes = await ask({
      title: t('term.ask_title'),
      body: el('div', {}, [
        el('p', { text: t('term.ask_body') }),
        el('pre', { class: 'term-ask-line' }, shownLine(view, line)),
        el('p', { text: t('term.ask_rule', { rule: step.verdict.rule_id, reason: step.verdict.reason }) }),
      ]),
      okText: t('term.ask_ok'),
      okHelp: 'term.ask_ok',
      okClass: 'danger',
    });
    if (!yes) {
      note(t('term.declined'), 'yellow');
      return;
    }
    await send(ctx, line, step.ask_id, true);
  } else if (step.kind === 'started') {
    if (step.history) note(t('term.history', { point: step.history }), 'muted');
    runId = view.run;
    update(ctx);
    follow(ctx, view.run);
  }
}

async function send(ctx, line, approved, quiet) {
  busy = true;
  update(ctx);
  try {
    const view = await ctx.call('terminal_run', approved ? { line, approved } : { line });
    busy = false;
    await handle(ctx, view, line, quiet);
  } catch (err) {
    add(errorBox(err));
  } finally {
    busy = false;
    update(ctx);
  }
}

function remember(line) {
  if (line && history[history.length - 1] !== line) history.push(line);
  if (history.length > MAX_HISTORY) history.shift();
  cursor = history.length;
  draft = '';
}

function onKey(event) {
  const input = event.target;
  const ctx = ctxRef;
  if (!ctx) return;
  if (event.key === 'Enter') {
    event.preventDefault();
    if (input.disabled) return;
    const line = input.value;
    input.value = '';
    remember(line.trim());
    if (!line.trim()) return;
    send(ctx, line, null, false);
  } else if (event.key === 'ArrowUp') {
    if (history.length === 0) return;
    event.preventDefault();
    if (cursor === history.length) draft = input.value;
    cursor = Math.max(0, cursor - 1);
    input.value = history[cursor];
  } else if (event.key === 'ArrowDown') {
    if (cursor >= history.length) return;
    event.preventDefault();
    cursor += 1;
    input.value = cursor === history.length ? draft : history[cursor];
  }
}

export function install(ctx) {
  ctxRef = ctx;
  $('term-line').addEventListener('keydown', onKey);
  onClick($('term-clear'), () => clear(out()));
  onClick($('term-close'), () => toggle(ctxRef));
  onClick($('term-stop'), async () => {
    try {
      await ctxRef.call('terminal_stop', {});
    } catch (err) {
      add(errorBox(err));
    }
  });
  setPrompt('');
  update(ctx);
}
