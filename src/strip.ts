// The exhibit strip: a numbered jump menu to every exhibit on the page, with the one being read underlined.

/** Section ids and the exhibits' own short names, in page order. */
const EXHIBITS: ReadonlyArray<{ id: string; title: string }> = [
	{ id: 'keyring', title: 'The keyring' },
	{ id: 'trust', title: 'Your trust settings' },
	{ id: 'validity', title: 'Compute web of trust' },
	{ id: 'scenarios', title: 'Break trust' },
	{ id: 'independent-observers', title: 'Same signatures. Different received records' },
	{ id: 'concepts', title: 'Web of Trust vs PKI' },
	{ id: 'realworld', title: 'In the real world' },
	{ id: 'challenge', title: 'Challenge' },
];

export function renderExhibitStrip(): HTMLElement {
	const nav = document.createElement('nav');
	nav.className = 'exhibit-strip';
	nav.setAttribute('aria-label', 'Exhibits');
	const items = EXHIBITS.map(
		(exhibit, i) =>
			`<li><a class="exhibit-strip-item" href="#${exhibit.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${exhibit.title}</a></li>`,
	).join('');
	nav.innerHTML = `<ol role="list">${items}</ol>`;
	return nav;
}

/**
 * Mark the exhibit being read: the last one whose top has passed just under the
 * sticky top bar, where a strip link lands it (scroll-margin-top is 5rem).
 */
export function trackExhibitStrip(): void {
	const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
	const targets = links.map((link) => document.getElementById(link.hash.slice(1)));
	let frame = 0;
	const update = (): void => {
		frame = 0;
		let current = -1;
		targets.forEach((target, index) => {
			if (target && target.getBoundingClientRect().top <= 96) current = index;
		});
		links.forEach((link, index) => {
			if (index === current) link.setAttribute('aria-current', 'true');
			else link.removeAttribute('aria-current');
		});
	};
	window.addEventListener(
		'scroll',
		() => {
			if (!frame) frame = requestAnimationFrame(update);
		},
		{ passive: true },
	);
	update();
}
