// Hand-written glue for gorsefuzz.wasm. The module exports plain C functions;
// strings come back through a buffer described by gf_out_ptr / gf_out_len.
'use strict';

const $ = (id) => document.getElementById(id);
const fmt = (n) => (n >= 1e6 ? (n / 1e6).toFixed(2) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(1) + 'k' : String(Math.round(n)));

let wasm = null;
let targets = [];
let running = false;
let status = null;
let history = [];
let rateHistory = [];
let execsPerFrame = 200;
let lastTick = 0;
let lastExecs = 0;
let started = false;

function readOut() {
  const ptr = wasm.gf_out_ptr();
  const len = wasm.gf_out_len();
  return new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, ptr, len));
}

function color(t) {
  // t in [0, 1]: pale sand to deep rust.
  const a = [246, 236, 214], b = [179, 71, 29];
  const c = a.map((v, i) => Math.round(v + (b[i] - v) * t));
  return `rgb(${c[0]},${c[1]},${c[2]})`;
}

function renderSource() {
  const t = targets[+$('target').value];
  const ol = $('source');
  ol.textContent = '';
  for (const line of t.source.replace(/\n$/, '').split('\n')) {
    const li = document.createElement('li');
    li.textContent = line || ' ';
    ol.appendChild(li);
  }
}

function paintHeat() {
  if (!status) return;
  const items = $('source').children;
  const hits = status.lineHits;
  let max = 1;
  for (const h of hits) if (h > max) max = h;
  const bugLines = new Set(status.crashes.map((c) => c.line));
  for (let i = 0; i < items.length; i++) {
    const h = hits[i + 1] ?? -1;
    const li = items[i];
    li.classList.toggle('cold', h === 0);
    li.classList.toggle('bug', bugLines.has(i + 1));
    li.style.background = h > 0 ? color(Math.log(1 + h) / Math.log(1 + max)) : '';
    li.style.color = h > 0 && Math.log(1 + h) / Math.log(1 + max) > 0.6 ? '#fff' : '';
  }
}

function drawChart(canvas, series, colors, labels) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (canvas.width !== Math.round(w * dpr)) { canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr); }
  const g = canvas.getContext('2d');
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);
  g.font = '11px Verdana, sans-serif';
  const left = 6, right = w - 6, top = 18, bottom = h - 18;
  g.strokeStyle = '#dcdad2';
  g.beginPath(); g.moveTo(left, bottom + 0.5); g.lineTo(right, bottom + 0.5); g.stroke();
  const xs = series[0].map((p) => p[0]);
  const xmax = Math.max(1, xs[xs.length - 1] || 1);
  series.forEach((s, k) => {
    const ymax = Math.max(1, ...s.map((p) => p[1]));
    g.strokeStyle = colors[k];
    g.lineWidth = 2;
    g.beginPath();
    s.forEach((p, i) => {
      const x = left + (right - left) * (p[0] / xmax);
      const y = bottom - (bottom - top) * (p[1] / ymax);
      if (i) g.lineTo(x, y); else g.moveTo(x, y);
    });
    g.stroke();
    g.fillStyle = colors[k];
    const last = s.length ? s[s.length - 1][1] : 0;
    g.fillText(`${labels[k]} ${fmt(last)}`, left + k * Math.min(150, (right - left) / 2), 12);
  });
  g.fillStyle = '#6b6a64';
  const xl = labels.length > 1 ? `${fmt(xmax)} execs` : `${xmax.toFixed(1)} s`;
  g.fillText(xl, right - g.measureText(xl).width, h - 4);
}

function renderStats() {
  if (!status) return;
  $('s-execs').textContent = fmt(status.execs);
  $('s-corpus').textContent = status.corpus;
  $('s-edges').textContent = status.edges;
  $('s-blocks').textContent = `${status.blocksHit}/${status.blocks}`;
  $('s-crashes').textContent = status.crashes.filter((c) => c.kind !== 'timeout').length;
  const box = $('crashes');
  if (status.crashes.length && box.dataset.n !== String(status.crashes.length)) {
    box.dataset.n = String(status.crashes.length);
    box.textContent = '';
    for (const c of status.crashes) {
      const d = document.createElement('div');
      d.className = 'crash';
      const n = c.input.split(' ').length, m = c.minimized ? c.minimized.split(' ').length : 0;
      d.innerHTML = `<div><b></b> at line ${c.line} after ${c.foundAt.toLocaleString('en-US')} executions${c.repaired ? ' (checksums repaired)' : ''}</div>
        <div class="muted">Input, ${n} bytes</div><div class="hex in"></div>
        <div class="muted">Minimized, ${m} bytes (removing any one byte loses the crash)</div><div class="hex min"></div>`;
      d.querySelector('b').textContent = c.kind;
      d.querySelector('.in').textContent = c.input;
      d.querySelector('.min').textContent = c.minimized || '(not minimized)';
      box.appendChild(d);
    }
  }
  drawChart($('c-corpus'), [history.map((p) => [p[0], p[1]]), history.map((p) => [p[0], p[2]])], ['#b3471d', '#2f6f8f'], ['corpus', 'edges']);
  drawChart($('c-rate'), [rateHistory], ['#2f6f8f'], ['execs/s']);
  paintHeat();
}

function start() {
  const flags = ['cmplog', 'dict', 'bypass'].map((k) => ($(k).checked ? 1 : 0));
  const seed = Math.max(0, Math.min(4294967295, Math.floor(+$('seed').value || 0)));
  wasm.gf_start(+$('target').value, seed, +$('schedule').value, ...flags);
  history = [[0, 0, 0]];
  rateHistory = [];
  status = null;
  $('crashes').innerHTML = '<p class="muted">None yet.</p>';
  delete $('crashes').dataset.n;
  started = true;
  lastExecs = 0;
  lastTick = performance.now();
  wasm.gf_step(0);
  status = JSON.parse(readOut());
  renderStats();
}

let t0 = 0;
function frame() {
  if (!running) return;
  const before = performance.now();
  wasm.gf_step(execsPerFrame);
  const spent = performance.now() - before;
  // Aim for about 14 ms of fuzzing per frame.
  execsPerFrame = Math.max(20, Math.min(200000, Math.round(execsPerFrame * Math.min(2, Math.max(0.5, 14 / Math.max(spent, 0.1))))));
  status = JSON.parse(readOut());
  const now = performance.now();
  history.push([status.execs, status.corpus, status.edges]);
  if (history.length > 600) history = history.filter((_, i) => i % 2 === 0);
  const bugs = status.crashes.filter((c) => c.kind !== 'timeout').length;
  const stopping = $('stop').checked && bugs > 0;
  // Sample the rate twice a second, and once more when the run ends early.
  if (now - lastTick > 500 || (stopping && now > lastTick && status.execs > lastExecs)) {
    const rate = ((status.execs - lastExecs) * 1000) / (now - lastTick);
    rateHistory.push([(now - t0) / 1000, rate]);
    $('s-rate').textContent = fmt(rate);
    lastTick = now;
    lastExecs = status.execs;
  }
  renderStats();
  if (stopping) {
    setRunning(false);
    return;
  }
  requestAnimationFrame(frame);
}

function setRunning(on) {
  running = on;
  $('run').textContent = on ? 'Pause' : started ? 'Resume' : 'Start';
  if (on) {
    if (!started) start();
    t0 = performance.now() - (rateHistory.length ? rateHistory[rateHistory.length - 1][0] * 1000 : 0);
    lastTick = performance.now();
    lastExecs = status ? status.execs : 0;
    requestAnimationFrame(frame);
  }
}

function reset() {
  setRunning(false);
  started = false;
  $('run').textContent = 'Start';
  renderSource();
  start();
}

async function main() {
  const bytes = await (await fetch('gorsefuzz.wasm')).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  wasm = instance.exports;
  wasm.gf_targets();
  targets = JSON.parse(readOut());
  const sel = $('target');
  targets.forEach((t, i) => {
    const o = document.createElement('option');
    o.value = String(i);
    o.textContent = `${t.name} (${t.bugs} bug${t.bugs > 1 ? 's' : ''})`;
    sel.appendChild(o);
  });
  const params = new URLSearchParams(location.search);
  const pick = targets.findIndex((t) => t.name === params.get('target'));
  if (pick >= 0) sel.value = String(pick);
  if (params.get('bypass') === '1') $('bypass').checked = true;
  if (params.get('seed')) $('seed').value = params.get('seed');
  for (const id of ['target', 'schedule', 'seed', 'cmplog', 'dict', 'bypass']) $(id).addEventListener('change', reset);
  $('run').addEventListener('click', () => setRunning(!running));
  $('reset').addEventListener('click', reset);
  window.addEventListener('resize', renderStats);
  reset();
  window.gorsefuzz = { status: () => status, running: () => running, start: () => setRunning(true) };
  if (params.get('autorun') === '1') setRunning(true);
}

main().catch((e) => {
  document.querySelector('main').insertAdjacentHTML('afterbegin', '<section class="panel"><b>Could not load the fuzzer:</b> <span id="err"></span></section>');
  $('err').textContent = String(e);
});
