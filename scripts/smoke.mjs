// Headless smoke test — desktop + mobile viewports, real interactions.
// Run after `npm run preview` is serving on http://localhost:4334 -- this
// lab's port, and what OWN_PORT below already uses. The comment said 4710,
// which belongs to crypto-lab-sm2-forge.
import { chromium, devices } from 'playwright';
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
 * Set SMOKE_URL to point this at an already-running server.
 */
const OWN_PORT = 4334;
const URL = process.env.SMOKE_URL ?? `http://localhost:${OWN_PORT}/crypto-lab-web-of-trust/`;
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

if (!process.env.SMOKE_URL) ownServer = await startOwnServer();



function assert(cond, msg) {
	if (!cond) {
		console.error('FAIL:', msg);
		process.exitCode = 1;
	} else {
		console.log('ok  :', msg);
	}
}

async function buildNetwork(page) {
	await page.click('#build-btn');
	await page.waitForFunction(
		() => /Generated \d+ keypairs/.test(document.querySelector('#build-status')?.textContent ?? ''),
		{ timeout: 10000 },
	);
}

async function run(label, deviceOpts) {
	console.log(`\n=== ${label} ===`);
	const browser = await chromium.launch();
	const ctx = await browser.newContext(deviceOpts ?? {});
	const page = await ctx.newPage();

	const errors = [];
	page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
	page.on('console', (m) => {
		if (m.type() === 'error') errors.push(`console.error: ${m.text()}`);
	});

	await page.goto(URL, { waitUntil: 'networkidle' });

	const h1 = await page.locator('h1').first().textContent();
	assert(h1?.trim() === 'Web of Trust', `h1 reads "Web of Trust" (got "${h1}")`);

	const skip = await page.locator('a.skip-link').first().textContent();
	assert(skip?.trim() === 'Skip to content', 'skip link present');

	// Dark is the only theme: the page pins it before first paint and the shared
	// header carries no toggle, so there is nothing to flip.
	const theme = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
	assert(theme === 'dark', `page is pinned to the dark theme (${theme})`);
	assert((await page.locator('#cl-theme-toggle').count()) === 0, 'no theme toggle in the shared header');

	// Build the sample network
	await buildNetwork(page);
	const identityCount = await page.locator('.identity-card').count();
	assert(identityCount === 9, `9 identities after build (got ${identityCount})`);
	const meCard = await page.locator('.identity-card--me').count();
	assert(meCard === 1, `exactly one "you" card (got ${meCard})`);

	// Auto-recompute kicks in after build — wait for validity table
	await page.waitForFunction(() => document.querySelectorAll('.validity-row').length > 0);
	const validRows = await page.locator('.validity-row--valid').count();
	const invalidRows = await page.locator('.validity-row--invalid').count();
	assert(validRows >= 6, `>=6 valid keys in baseline (got ${validRows})`);
	assert(invalidRows >= 2, `>=2 invalid keys in baseline — Heretic, Stranger (got ${invalidRows})`);

	// Trust radiogroup: arrow-key navigation
	const aliceGroup = page.locator('.trust-row[data-name="Alice"] .trust-row-buttons');
	await aliceGroup.waitFor();
	const activePill = aliceGroup.locator('.trust-pill[tabindex="0"]');
	await activePill.focus();
	const beforeLevel = await activePill.getAttribute('data-level');
	await page.keyboard.press('ArrowRight');
	const afterLevel = await page.evaluate(
		() => document.activeElement?.getAttribute('data-level') ?? '',
	);
	assert(beforeLevel !== afterLevel, `ArrowRight moves focus to next trust pill (${beforeLevel} → ${afterLevel})`);
	const aliceTrust = await page.evaluate(() => {
		const btn = document.querySelector('.trust-row[data-name="Alice"] .trust-pill.is-active');
		return btn?.getAttribute('data-level') ?? '';
	});
	assert(aliceTrust === afterLevel, `ArrowRight also selects (Alice now ${aliceTrust})`);
	await page.keyboard.press('Home');
	const homeLevel = await page.evaluate(
		() => document.activeElement?.getAttribute('data-level') ?? '',
	);
	assert(homeLevel === 'full', `Home jumps to first pill (got ${homeLevel})`);

	// Forged certification scenario — Stranger must stay invalid
	await page.click('#scn-forge');
	await page.waitForTimeout(300);
	const forgeLog = await page.locator('.wot-log-line').first().textContent();
	assert(/Forged certification rejected/.test(forgeLog ?? ''), 'forged cert was rejected by signature check');
	const strangerRow = page.locator('.validity-row').filter({ hasText: 'Stranger' });
	const strangerBadge = await strangerRow.locator('.scenario-status--invalid').count();
	assert(strangerBadge === 1, 'Stranger stays INVALID after forged cert');

	// Over-trust Eve → Heretic should flip valid
	await page.click('#scn-overtrust');
	await page.waitForTimeout(300);
	const heretic = page.locator('.validity-row').filter({ hasText: 'Heretic' });
	const hereticValid = await heretic.locator('.scenario-status--valid').count();
	assert(hereticValid === 1, 'Heretic becomes valid when Eve is over-trusted');

	// Depth cutoff
	await page.click('#scn-depth');
	await page.waitForTimeout(300);
	const depthLog = await page.locator('.wot-log-line').first().textContent();
	assert(/maxDepth = 1/.test(depthLog ?? ''), 'depth-cutoff scenario logs the new maxDepth');

	// Reset baseline
	await page.click('#scn-reset');
	await page.waitForFunction(
		() => document.querySelectorAll('.validity-row--valid').length >= 6,
		{ timeout: 10000 },
	);

	// SVG trust graph rendered (Item 1)
	const svgNodes = await page.locator('.graph-node').count();
	assert(svgNodes >= 9, `SVG graph rendered with >=9 nodes (got ${svgNodes})`);
	const svgEdges = await page.locator('.graph-link').count();
	assert(svgEdges >= 9, `SVG graph has >=9 edges (got ${svgEdges})`);

	// Trust-path tracing: click Frank's node, trace explains the whole chain
	const frankNode = page.locator('.graph-node-group[data-name="Frank"]');
	await frankNode.scrollIntoViewIfNeeded();
	await frankNode.click();
	await page.waitForFunction(
		() => /Frank/.test(document.querySelector('#trace-panel')?.textContent ?? ''),
		{ timeout: 5000 },
	);
	const traceText = await page.locator('#trace-panel').textContent();
	assert(/why is Frank/i.test(traceText ?? ''), 'trace panel explains why Frank is valid');
	assert(/depth 0/.test(traceText ?? ''), 'trace walks back to the depth-0 anchor (You)');
	const tracedEdges = await page.locator('.graph-link--traced').count();
	assert(tracedEdges >= 4, `trace highlights the introduction-chain edges (got ${tracedEdges})`);
	await page.click('[data-action="trace-clear"]');
	await page.waitForFunction(() => document.querySelectorAll('.graph-link--traced').length === 0);
	const hintVisible = await page.locator('#trace-panel .trace-hint').count();
	assert(hintVisible === 1, 'clearing the trace restores the hint');

	// Item 4: cert payload inspector opens modal
	const firstInspectBtn = page.locator('[data-action="inspect"]').first();
	await firstInspectBtn.scrollIntoViewIfNeeded();
	await firstInspectBtn.click();
	await page.waitForFunction(() => document.querySelector('#inspect-modal')?.open === true, { timeout: 3000 });
	const payloadVisible = await page.locator('#inspect-body .inspect-block').first().textContent();
	assert(/certify:/.test(payloadVisible ?? ''), 'inspect modal shows certify: payload bytes');
	const hexBlocks = await page.locator('#inspect-body .inspect-block--hex').count();
	assert(hexBlocks >= 2, `inspect modal renders hex blocks for payload and signature (got ${hexBlocks})`);
	await page.click('#inspect-modal .inspect-close');
	await page.waitForFunction(() => document.querySelector('#inspect-modal')?.open !== true);

	// Reset to a clean baseline so the revocation assertions aren't
	// confused by depth-cutoff state from the previous scenario.
	await page.click('#scn-reset');
	await page.waitForFunction(
		() => document.querySelectorAll('.validity-row--valid').length >= 6,
		{ timeout: 10000 },
	);

	// Item 2: revoke a certification — Eve was signed by Alice; revoke that
	// cert and Eve must become invalid on recompute.
	const aliceEveRevoke = page
		.locator('.cert-row')
		.filter({ has: page.locator('.cert-row-signer', { hasText: /^Alice$/ }) })
		.filter({ has: page.locator('.cert-row-subject', { hasText: /^Eve$/ }) })
		.locator('[data-action="revoke-cert"]');
	await aliceEveRevoke.scrollIntoViewIfNeeded();
	await aliceEveRevoke.click();
	await page.waitForTimeout(400);
	const eveValidityRow = page
		.locator('.validity-row')
		.filter({ has: page.locator('td strong', { hasText: /^Eve$/ }) });
	const eveInvalid = await eveValidityRow.locator('.scenario-status--invalid').count();
	assert(eveInvalid === 1, 'after revoking Alice→Eve, Eve is INVALID');

	// Item 2: revoke a key (Bob) → Bob's signatures are dropped, but Bob
	// himself stays valid because You signed Bob directly.
	const bobRevoke = page.locator('.identity-card').filter({ hasText: 'Bob' }).locator('[data-action="revoke-key"]');
	await bobRevoke.scrollIntoViewIfNeeded();
	await bobRevoke.click();
	await page.waitForTimeout(400);
	const bobCard = page.locator('.identity-card--revoked').filter({ hasText: 'Bob' });
	assert((await bobCard.count()) === 1, 'Bob shows up as revoked after self-revocation');

	// Item 3: SKS-style flood scenario. Reset first so the assertions start
	// clean (revoked Bob / Eve carry over otherwise).
	await page.click('#scn-reset');
	await page.waitForFunction(
		() => document.querySelectorAll('.validity-row--valid').length >= 6,
		{ timeout: 10000 },
	);
	await page.click('#scn-flood');
	await page.waitForFunction(
		() => document.querySelectorAll('.identity-card').length >= 50,
		{ timeout: 30000 },
	);
	const totalIdents = await page.locator('.identity-card').count();
	assert(totalIdents >= 59, `flood added >=50 identities (total now ${totalIdents})`);
	const floodLog = await page.locator('.wot-log-line').first().textContent();
	assert(/STAYS INVALID/.test(floodLog ?? ''), 'flood log explains Stranger stays invalid');
	const strangerAfterFlood = page.locator('.validity-row').filter({ hasText: 'Stranger' }).first();
	const strangerStillInvalid = await strangerAfterFlood.locator('.scenario-status--invalid').count();
	assert(strangerStillInvalid === 1, 'Stranger remains INVALID after 50-signature flood');

	// Flood collapse: trust controls and validity table must stay legible
	const floodTrustRows = await page.locator('.trust-row[data-name^="Flood"]').count();
	assert(floodTrustRows === 0, 'flood signers are hidden from trust controls');
	const floodNote = await page.locator('.wot-flood-note').count();
	assert(floodNote === 1, 'trust controls explain the hidden flood signers');
	const floodSummaryRows = await page.locator('.validity-row--flood').count();
	assert(floodSummaryRows === 1, 'validity table collapses flooders into one summary row');
	const validityRowCount = await page.locator('.validity-row').count();
	assert(validityRowCount <= 12, `validity table stays legible after flood (got ${validityRowCount} rows)`);

	// Reset before tail-of-page assertions
	await page.click('#scn-reset');
	await page.waitForFunction(
		() => document.querySelectorAll('.validity-row--valid').length >= 6,
		{ timeout: 10000 },
	);

	// Concept cards / comparison table
	const compareRows = await page.locator('#concepts table tbody tr').count();
	assert(compareRows >= 5, `WoT-vs-PKI comparison has >=5 rows (got ${compareRows})`);
	const conceptCards = await page.locator('#concepts .panel-card').count();
	assert(conceptCards >= 4, `concept cards present (got ${conceptCards})`);
	const realCards = await page.locator('#realworld .panel-card').count();
	assert(realCards >= 8, `real-world + pitfalls cards present (got ${realCards})`);

	// Guided tour present in the scenarios section
	const tourSummary = await page.locator('.guided-tour summary').textContent();
	assert(/Guided tour/.test(tourSummary ?? ''), 'guided tour details block present');

	// Scripture footer is last visible paragraph (excluding the inspect
	// modal, which is a sibling of the footer in DOM order but lives in a
	// <dialog> and is only shown on demand).
	const lastText = await page.evaluate(() => {
		const ps = Array.from(document.querySelectorAll('p')).filter((p) => !p.closest('dialog'));
		return ps[ps.length - 1]?.textContent?.trim() ?? '';
	});
	assert(/glory of God/.test(lastText), 'scripture footer is last paragraph');

	// No horizontal overflow
	const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
	const clientWidth = await page.evaluate(() => document.documentElement.clientWidth);
	assert(scrollWidth <= clientWidth + 1, `no horizontal overflow (sw=${scrollWidth} cw=${clientWidth})`);

	// Touch-target check for trust pills (WCAG 2.5.5)
	const pillBox = await page.locator('.trust-pill').first().boundingBox();
	if (pillBox) {
		assert(pillBox.height >= 44 && pillBox.width >= 44, `trust pills >=44x44 (got ${Math.round(pillBox.width)}x${Math.round(pillBox.height)})`);
	}

	if (errors.length) {
		console.error('CONSOLE / PAGE ERRORS:');
		errors.forEach((e) => console.error('  ' + e));
		process.exitCode = 1;
	} else {
		console.log('ok  : no console errors');
	}

	await browser.close();
}

await run('desktop 1280x800', { viewport: { width: 1280, height: 800 } });
await run('mobile iPhone 12', devices['iPhone 12']);
await run('narrow 360x740', { viewport: { width: 360, height: 740 } });

stopOwnServer();

if (process.exitCode) {
	console.error('\nSMOKE: FAIL');
} else {
	console.log('\nSMOKE: PASS');
}
