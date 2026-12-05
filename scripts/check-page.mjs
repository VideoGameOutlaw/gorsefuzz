// Serves web/dist, runs the fuzzer in Chromium at desktop and 375 px widths
// with Verdana forced, checks for horizontal overflow and that a bug is found,
// and saves screenshots to docs/. Needs `npm i playwright` (or set
// PLAYWRIGHT_MODULE to its path) and a Chromium that Playwright can launch.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'web', 'dist');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm' };
const server = createServer(async (req, res) => {
  const path = new URL(req.url, 'http://x').pathname;
  try {
    const body = await readFile(join(dist, path === '/' ? 'index.html' : path));
    res.writeHead(200, { 'content-type': types[extname(path)] || 'text/html' });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}/`;
const browser = await chromium.launch({ args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'] });
let failed = false;
const views = [
  ['hero', 1280, 1000, 'target=chunks&bypass=1&seed=1'],
  ['mobile', 375, 900, 'target=maze&seed=1'],
];
for (const [name, width, height, query] of views) {
  const page = await browser.newPage({ viewport: { width, height } });
  page.on('pageerror', (e) => { console.log(name, 'page error', e.message); failed = true; });
  page.on('console', (m) => m.type() === 'error' && (console.log(name, m.text()), (failed = true)));
  await page.goto(`${base}?${query}&autorun=1`);
  await page.addStyleTag({ content: '*{font-family: Verdana !important}' });
  await page.waitForFunction(() => window.gorsefuzz && window.gorsefuzz.status() && window.gorsefuzz.status().crashes.length > 0, null, { timeout: 120000 });
  await page.waitForTimeout(800);
  const s = await page.evaluate(() => window.gorsefuzz.status());
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  const wide = await page.evaluate(() => [...document.querySelectorAll('body *')].filter((e) => e.getBoundingClientRect().right > document.documentElement.clientWidth + 0.5).map((e) => e.tagName + '.' + e.className).slice(0, 5));
  console.log(`${name}: ${s.crashes[0].kind} at line ${s.crashes[0].line} after ${s.crashes[0].foundAt} execs; minimized ${s.crashes[0].minimized}; overflow ${overflow}px ${wide.join(' ')}`);
  if (overflow > 0 || wide.length) failed = true;
  await page.getByRole('button', { name: 'Reset' }).isVisible();
  await page.screenshot({ path: join(root, 'docs', `${name}.png`), fullPage: name === 'mobile' });
  await page.close();
}
await browser.close();
server.close();
process.exit(failed ? 1 : 0);
