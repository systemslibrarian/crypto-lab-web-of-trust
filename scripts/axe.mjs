// axe-core accessibility audit against the live preview build.
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { spawn, spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/* Own the server this suite tests.
 *
 * This file used to point at a fixed localhost port and assume `npm run
 * preview` was already serving it, without checking whose server answered. A
 * port held by another project -- or by a sibling lab previewed on the same
 * workstation -- answers the goto, and every assertion after it describes
 * someone else's page. Port 4334 is this lab's own in the fleet registry
 * (crypto-lab/tools/playwright-ports.json); it was 4710, which the registry
 * assigns to crypto-lab-sm2-forge. --strictPort refuses to move, so a
 * collision now fails loudly here instead of testing the wrong app quietly.
 *
 * Set AXE_URL to point this at an already-running server.
 */
const OWN_PORT = 4334;
const URL = process.env.AXE_URL ?? `http://localhost:${OWN_PORT}/crypto-lab-web-of-trust/`;
let ownServer = null;

async function reachable(u) {
	try {
		return (await fetch(u, { redirect: 'follow' })).ok;
	} catch {
		return false;
	}
}

async function startOwnServer() {
	// Build EVERY time, not only when dist/ is missing. The old condition let
	// this harness smoke-test whatever bundle was already in dist/: a source
	// change could be asserted against the previous build and report a pass it
	// had not earned. CI never saw it because its build step runs first, so the
	// stale-bundle pass only appeared locally -- which is exactly where a
	// correction gets checked before it is pushed.
	{
		const built = spawnSync('npm', ['run', 'build'], { cwd: REPO_ROOT, encoding: 'utf8' });
		if (built.status !== 0) {
			console.error('FAIL: could not build before starting the preview server');
			console.error((built.stdout ?? '') + (built.stderr ?? ''));
			process.exit(1);
		}
	}
	const child = spawn('npm', ['run', 'preview', '--', '--port', String(OWN_PORT), '--strictPort'], {
		cwd: REPO_ROOT,
		stdio: ['ignore', 'pipe', 'pipe'],
	});
	let log = '';
	child.stdout.on('data', (d) => (log += d));
	child.stderr.on('data', (d) => (log += d));
	for (let i = 0; i < 60; i++) {
		if (await reachable(URL)) return child;
		if (child.exitCode !== null) break;
		await new Promise((r) => setTimeout(r, 500));
	}
	console.error(`FAIL: preview did not come up on port ${OWN_PORT} within 30s.`);
	console.error('      --strictPort does not move, so this is a port collision or a build fault:');
	console.error(log.trim() || '      (the server printed nothing)');
	try {
		if (child.exitCode === null) process.kill(child.pid);
	} catch {}
	process.exit(1);
}

/* By pid, and only the child this process started -- never by pattern. */
function stopOwnServer() {
	if (ownServer?.exitCode === null) {
		try {
			process.kill(ownServer.pid);
		} catch {}
	}
}

if (!process.env.AXE_URL) ownServer = await startOwnServer();


const require = createRequire(import.meta.url);
const axeSource = readFileSync(require.resolve('axe-core'), 'utf8');


async function audit(label, viewport, theme) {
	console.log(`\n=== axe: ${label} (${theme}) ===`);
	const browser = await chromium.launch();
	const ctx = await browser.newContext({ viewport });
	await ctx.addInitScript((t) => {
		try { localStorage.setItem('theme', t); } catch {}
	}, theme);
	const page = await ctx.newPage();
	await page.goto(URL, { waitUntil: 'networkidle' });

	// Build the sample network so the dynamic UI (identity cards, trust
	// controls, validity table) is rendered before axe runs.
	await page.click('#build-btn');
	await page.waitForFunction(
		() => /Generated \d+ keypairs/.test(document.querySelector('#build-status')?.textContent ?? ''),
		{ timeout: 10000 },
	);
	await page.waitForFunction(() => document.querySelectorAll('.validity-row').length > 0);

	await page.addScriptTag({ content: axeSource });
	const result = await page.evaluate(async () => {
		// @ts-ignore
		return await window.axe.run(document, {
			runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
		});
	});
	const v = result.violations;
	if (v.length === 0) {
		console.log('ok  : no WCAG 2.1 A/AA violations');
	} else {
		console.error(`FAIL: ${v.length} violation(s)`);
		for (const violation of v) {
			console.error(`  - [${violation.impact}] ${violation.id}: ${violation.help}`);
			for (const node of violation.nodes.slice(0, 3)) {
				console.error(`      target: ${node.target.join(' ')}`);
				if (node.any?.[0]?.message) console.error(`      reason: ${node.any[0].message}`);
			}
		}
		process.exitCode = 1;
	}
	console.log(`     passes: ${result.passes.length}, incomplete: ${result.incomplete.length}`);
	for (const inc of result.incomplete) {
		console.log(`     incomplete: ${inc.id} — ${inc.help} (${inc.nodes.length} node${inc.nodes.length === 1 ? '' : 's'})`);
	}
	await browser.close();
}

await audit('desktop 1280', { width: 1280, height: 800 }, 'light');
await audit('desktop 1280', { width: 1280, height: 800 }, 'dark');
await audit('mobile 390', { width: 390, height: 844 }, 'light');
await audit('mobile 390', { width: 390, height: 844 }, 'dark');
await audit('narrow 360', { width: 360, height: 740 }, 'light');
await audit('narrow 360', { width: 360, height: 740 }, 'dark');

stopOwnServer();

if (process.exitCode) console.error('\nAXE: FAIL');
else console.log('\nAXE: PASS');
