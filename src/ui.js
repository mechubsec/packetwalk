// The page. Config text only ever reaches the DOM through textContent and .value.

import { parse } from './junos.js';
import { walk } from './walk.js';
import { SAMPLE_CONFIG, EXAMPLES } from './sample.js';

const LINE_HEIGHT = 24;
const STEP_MS = 320;
const STAGE_NAMES = { arrives: 'Arrives', screen: 'Screen', dnat: 'Destination NAT', route: 'Route', host: 'Host inbound', policy: 'Policy', snat: 'Source NAT', egress: 'Leaves' };
const STATE_WORDS = { pass: 'passed', stop: 'stopped here', unknown: "can't tell", skipped: 'not reached' };
const VERDICT_WORDS = { through: 'Gets through', dropped: 'Dropped', host: 'Delivered to the firewall', unknown: "Can't tell" };
const FIELDS = ['sourceIp', 'destIp', 'protocol', 'destPort', 'sourcePort', 'ingress'];

const byId = (id) => document.getElementById(id);
const element = (tag, attributes = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children);
  return node;
};
const stillness = matchMedia('(prefers-reduced-motion: reduce)');
let timers = [];

/** A textarea with line numbers and highlighted lines. */
function editorFor(area) {
  const box = area.closest('.editor');
  const gutter = box.querySelector('.gutter');
  const bands = box.querySelector('.bands');
  const numbers = element('div', { class: 'numbers' });
  gutter.append(numbers);
  let marked = [];
  const follow = () => {
    gutter.scrollTop = area.scrollTop;
    bands.replaceChildren(...marked.map((line) => {
      const band = element('div');
      band.style.top = `${8 + (line - 1) * LINE_HEIGHT - area.scrollTop}px`;
      return band;
    }));
  };
  const number = () => {
    const count = area.value.split('\n').length;
    numbers.replaceChildren(...Array.from({ length: count }, (_, i) => element('div', marked.includes(i + 1) ? { class: 'hit' } : {}, String(i + 1))));
    follow();
  };
  area.addEventListener('scroll', follow);
  area.addEventListener('input', () => { marked = []; number(); byId('stale').hidden = false; });
  return {
    set(text) { area.value = text; marked = []; number(); },
    show(lines, first) {
      marked = lines;
      number();
      area.scrollTop = Math.max(0, (first - 4) * LINE_HEIGHT);
      follow();
      box.scrollIntoView({ block: 'nearest', behavior: stillness.matches ? 'auto' : 'smooth' });
    },
    clear() { marked = []; number(); },
  };
}

const editors = [editorFor(byId('config')), editorFor(byId('second'))];
const comparing = () => !byId('second-box').hidden;

/** Buttons that jump to the lines, one per run of neighbouring lines. */
function lineButtons(lines, editor) {
  const sorted = [...new Set(lines)].sort((a, b) => a - b);
  const runs = [];
  for (const line of sorted) {
    const last = runs[runs.length - 1];
    if (last && line === last[1] + 1) last[1] = line;
    else runs.push([line, line]);
  }
  return element('div', { class: 'lines' }, ...runs.map(([first, last]) => {
    const button = element('button', { type: 'button' }, first === last ? `line ${first}` : `lines ${first}-${last}`);
    button.addEventListener('click', () => editor.show(sorted, first));
    return button;
  }));
}

function commandRow(command) {
  const code = element('code', {}, command);
  const button = element('button', { type: 'button', 'aria-label': `Copy: ${command}` }, 'Copy');
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(command);
      button.textContent = 'Copied';
    } catch {
      getSelection().selectAllChildren(code);
      button.textContent = 'Selected';
    }
  });
  return element('div', { class: 'command' }, code, button);
}

/** Move the marker down the path, one stage at a time, to where the walk ended. */
function travel(items, steps) {
  if (stillness.matches) return;
  const marker = element('span', { class: 'marker', 'aria-hidden': 'true' });
  items[0].parentNode.append(marker);
  const reached = steps.filter((step) => step.state !== 'skipped').length;
  items.slice(1, reached).forEach((item) => item.classList.add('waiting'));
  for (let i = 0; i < reached; i++) {
    timers.push(setTimeout(() => {
      items[i].classList.remove('waiting');
      marker.style.transform = `translateY(${items[i].offsetTop}px)`;
    }, i * STEP_MS));
  }
}

/** The summary without the verdict words already shown above it. */
function sentence({ summary, verdict }) {
  const rest = summary.replace(`${VERDICT_WORDS[verdict]}: `, '');
  return rest.charAt(0).toUpperCase() + rest.slice(1);
}

function renderWalk(result, model, editor, changed, title) {
  const panel = element('div', { class: 'walk' }, element('h3', {}, title));
  const items = result.steps.map((step) => {
    const item = element('li', { class: step.state },
      element('span', { class: 'node', 'aria-hidden': 'true' }),
      element('div', {},
        element('span', { class: 'name' }, STAGE_NAMES[step.stage]),
        element('span', { class: 'tag state' }, STATE_WORDS[step.state]),
        ...(changed.has(step.stage) ? [element('span', { class: 'tag changed' }, 'changed')] : [])),
      element('div', {}, step.text));
    if (step.lines.length) item.append(lineButtons(step.lines, editor));
    return item;
  });
  if (items.length) panel.append(element('ol', { class: 'path' }, ...items));
  panel.append(element('div', { class: `verdict ${result.verdict}` }, element('b', {}, VERDICT_WORDS[result.verdict]), sentence(result)));
  const out = result.packetOut;
  if (out) {
    const port = (number) => (number === null ? '' : ` port ${number}`);
    panel.append(element('p', { class: 'muted' }, `Leaves as ${out.protocol}: source ${out.sourceIp ?? 'unknown'}, destination ${out.destIp}${port(out.destPort)}. Source port translation is not modelled.`));
  }
  if (result.caveats.length) panel.append(element('h3', {}, 'Caveats'), element('ul', {}, ...result.caveats.map((text) => element('li', {}, text))));
  if (model.notUnderstood.length) {
    panel.append(element('h3', {}, 'Not understood'), element('ul', {}, ...model.notUnderstood.slice(0, 50).map((entry) => element('li', {}, entry.text, lineButtons([entry.line], editor)))));
    if (model.notUnderstood.length > 50) panel.append(element('p', { class: 'muted' }, `And ${model.notUnderstood.length - 50} more.`));
  }
  if (result.commands.length) {
    panel.append(element('h3', {}, 'Check it on the device'),
      element('p', { class: 'muted' }, 'Run both. The first ignores global policies.'),
      ...result.commands.map(commandRow));
    if (byId('protocol').value === 'icmp') panel.append(element('p', { class: 'muted' }, 'For ping the two port numbers are placeholders.'));
  }
  if (items.length) travel(items, result.steps);
  return panel;
}

/** Stages whose text or state differ, and one sentence about it. */
function compare(before, after) {
  const changed = new Set();
  for (const stage of Object.keys(STAGE_NAMES)) {
    const [a, b] = [before, after].map((result) => result.steps.find((step) => step.stage === stage));
    if (a?.state !== b?.state || a?.text !== b?.text) changed.add(stage);
  }
  const names = [...changed].map((stage) => STAGE_NAMES[stage]).join(', ');
  let sentence = 'For this packet, both configs walk the same way.';
  if (before.verdict !== after.verdict) sentence = `The verdict changed from "${VERDICT_WORDS[before.verdict]}" to "${VERDICT_WORDS[after.verdict]}"${names ? ` (differs at ${names})` : ''}.`;
  else if (changed.size) sentence = `The verdict is still "${VERDICT_WORDS[after.verdict]}", but these stages differ: ${names}.`;
  return { changed, sentence };
}

function showErrors(field, message) {
  for (const name of FIELDS.slice(0, -1)) {
    byId(`${name}-error`).textContent = name === field ? message : '';
    byId(name).setAttribute('aria-invalid', String(name === field));
  }
}

function listInterfaces(model) {
  const chosen = byId('ingress').value;
  const names = Object.values(model.zones).flatMap((zone) => Object.keys(zone.interfaces));
  byId('ingress').replaceChildren(element('option', { value: '' }, 'auto'), ...names.map((name) => element('option', { value: name }, name)));
  byId('ingress').value = names.includes(chosen) ? chosen : '';
}

function walkNow() {
  const texts = [byId('config').value, ...(comparing() ? [byId('second').value] : [])];
  const models = texts.map(parse);
  listInterfaces(models[0]);
  const input = Object.fromEntries(FIELDS.map((name) => [name, byId(name).value]));
  let results;
  try {
    results = models.map((model) => walk(model, input));
  } catch (error) {
    if (!error.field) throw error;
    showErrors(error.field, error.message);
    byId(error.field).focus();
    byId('stale').hidden = false;
    return;
  }
  showErrors(null);
  timers.forEach(clearTimeout);
  timers = [];
  editors.forEach((editor) => editor.clear());
  byId('stale').hidden = true;
  const difference = results.length > 1 ? compare(...results) : null;
  byId('difference').hidden = !difference;
  byId('difference').textContent = difference?.sentence ?? '';
  // Attach before travel() measures positions.
  byId('walks').replaceChildren();
  results.forEach((result, i) => {
    const slot = element('div');
    byId('walks').append(slot);
    const title = results.length > 1 ? ['First config', 'Second config'][i] : 'This packet';
    slot.replaceWith(renderWalk(result, models[i], editors[i], difference?.changed ?? new Set(), title));
  });
  byId('announce').textContent = results.map((result) => VERDICT_WORDS[result.verdict]).join(', then ');
}

function fill(example) {
  for (const name of FIELDS) byId(name).value = example[name] ?? '';
}

byId('examples').append(...EXAMPLES.map((example) => {
  const button = element('button', { type: 'button' }, example.label);
  button.addEventListener('click', () => {
    fill(example);
    walkNow();
  });
  return button;
}));
byId('packet').addEventListener('submit', (event) => { event.preventDefault(); walkNow(); });
byId('packet').addEventListener('input', () => { byId('stale').hidden = false; });
byId('compare').addEventListener('click', () => {
  const opening = !comparing();
  byId('second-box').hidden = !opening;
  byId('configs').classList.toggle('two', opening);
  byId('compare').setAttribute('aria-expanded', String(opening));
  byId('compare').textContent = opening ? 'Stop comparing' : 'Compare with a second config';
  if (opening && !byId('second').value) editors[1].set(byId('config').value);
  walkNow();
});

editors[0].set(SAMPLE_CONFIG);
listInterfaces(parse(SAMPLE_CONFIG));
fill(EXAMPLES[0]);
walkNow();
