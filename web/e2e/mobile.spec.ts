import type { Page } from '@playwright/test';
import { test, expect } from './fixtures';

test.use({
	viewport: { width: 375, height: 812 },
	isMobile: true,
	hasTouch: true,
	locale: 'de-DE',
	serviceWorkers: 'block',
});

const routes = [
	'/dashboard',
	'/query-log',
	'/names',
	'/zones',
	'/forward-zones',
	'/profiles',
	'/filter-lists',
	'/filter-sets',
	'/rules',
	'/clients',
	'/doh-clients',
	'/listeners',
	'/resolver',
	'/tls',
	'/cluster',
	'/alerts',
	'/test-query',
	'/feedback',
	'/settings',
	'/settings/config',
	'/settings/mcp',
	'/login',
];

async function openRoute(page: Page, route: string): Promise<void> {
	await page.goto(route);
	if (route === '/login') {
		await expect(page.getByRole('heading', { name: 'DNScraft', exact: true })).toBeVisible();
		await expect(page.locator('form')).toBeVisible();
		return;
	}
	await expect(page.locator('main #page-title')).toBeVisible();
	await expect(page.locator('main').getByText('Lädt …', { exact: true })).toHaveCount(0);
}

async function layoutViolations(page: Page, route: string): Promise<string[]> {
	return page.evaluate(
		(rootSelector) => {
			const root = document.querySelector(rootSelector);
			if (!root) throw new Error(`Missing layout root: ${rootSelector}`);
			const violations: string[] = [];
			const viewportWidth = window.innerWidth;

			const visible = (el: Element): boolean => {
				const rect = el.getBoundingClientRect();
				const style = getComputedStyle(el);
				return (
					rect.width > 0 &&
					rect.height > 0 &&
					el.checkVisibility() &&
					style.display !== 'none' &&
					style.visibility !== 'hidden' &&
					style.visibility !== 'collapse'
				);
			};
			const describe = (el: Element, rect: DOMRect): string => {
				const className = el.getAttribute('class') ?? '';
				const value = 'value' in el ? String(el.value) : '';
				const text = (
					el.textContent ||
					el.getAttribute('aria-label') ||
					el.getAttribute('placeholder') ||
					value
				)
					.replace(/\s+/g, ' ')
					.trim()
					.slice(0, 100);
				return `tag=${el.tagName.toLowerCase()} class=${JSON.stringify(className)} text=${JSON.stringify(text)} size=${rect.width.toFixed(1)}x${rect.height.toFixed(1)}px`;
			};
			const exemptOverflow = (el: Element): boolean => {
				for (let node: Element | null = el; node; node = node.parentElement) {
					if (node.tagName === 'TEXTAREA') return true;
					const overflowX = getComputedStyle(node).overflowX;
					if (
						(overflowX === 'auto' || overflowX === 'scroll') &&
						(node.tagName === 'PRE' || node.querySelector('table'))
					) {
						return true;
					}
					if (node === root) break;
				}
				return false;
			};
			const textTypes = new Set([
				'checkbox',
				'radio',
				'file',
				'hidden',
				'button',
				'submit',
				'reset',
				'range',
				'color',
				'image',
			]);

			for (const el of root.querySelectorAll('*')) {
				if (!visible(el)) continue;
				const rect = el.getBoundingClientRect();
				const tag = el.tagName;
				const type = tag === 'INPUT' ? (el as HTMLInputElement).type : '';
				const textInput = tag === 'INPUT' && !textTypes.has(type);

				if (rect.right > viewportWidth && !exemptOverflow(el)) {
					violations.push(
						`overflow right=${rect.right.toFixed(1)} viewport=${viewportWidth} ${describe(el, rect)}`,
					);
				}
				if (tag === 'SELECT' || tag === 'TEXTAREA' || textInput) {
					const fontSize = Number.parseFloat(getComputedStyle(el).fontSize);
					if (fontSize < 16) {
						violations.push(`font-size=${fontSize}px ${describe(el, rect)}`);
					}
				}
				const buttonInput = ['button', 'submit', 'reset', 'image'].includes(type);
				const hitTarget =
					tag === 'BUTTON' ||
					tag === 'SUMMARY' ||
					tag === 'SELECT' ||
					tag === 'TEXTAREA' ||
					textInput ||
					buttonInput;
				if (hitTarget && rect.width > 1 && rect.height > 1 && rect.height < 43.5) {
					violations.push(`height=${rect.height.toFixed(1)}px ${describe(el, rect)}`);
				}
			}
			return violations;
		},
		route === '/login' ? 'body' : 'main',
	);
}

for (const route of routes) {
	test(`${route}: mobile overflow, font sizes and touch targets`, async ({ page }) => {
		await openRoute(page, route);
		const violations = await layoutViolations(page, route);
		expect(violations.length, violations.join('\n') || 'mobile layout').toBe(0);
	});
}

test('/query-log: both radiogroups fit the viewport', async ({ page }) => {
	await openRoute(page, '/query-log');
	const groups = page.locator('main').getByRole('radiogroup');
	await expect(groups).toHaveCount(2);
	const options = groups.getByRole('radio');
	await expect(options).toHaveCount(9);
	const offenders = await options.evaluateAll((elements) =>
		elements.flatMap((el) => {
			const rect = el.getBoundingClientRect();
			if (
				rect.left >= 0 &&
				rect.top >= 0 &&
				rect.right <= window.innerWidth &&
				rect.bottom <= window.innerHeight
			) {
				return [];
			}
			return [
				`tag=${el.tagName.toLowerCase()} class=${JSON.stringify(el.getAttribute('class') ?? '')} text=${JSON.stringify(el.textContent?.trim())} size=${rect.width.toFixed(1)}x${rect.height.toFixed(1)}px rect=${rect.left.toFixed(1)},${rect.top.toFixed(1)},${rect.right.toFixed(1)},${rect.bottom.toFixed(1)} viewport=${window.innerWidth}x${window.innerHeight}`,
			];
		}),
	);
	expect(offenders.length, offenders.join('\n')).toBe(0);
});

test('/dashboard: blocked tile opens a usable allow dialog', async ({ page }) => {
	await openRoute(page, '/dashboard');
	const blockedLabel = page.getByText('Blockiert', { exact: true });
	await expect(blockedLabel).toBeVisible();
	const blockedTile = blockedLabel.locator('xpath=ancestor-or-self::a[1]');
	await expect(blockedTile).toHaveCount(1);
	const href = await blockedTile.getAttribute('href');
	const target = new URL(href ?? '', page.url());
	expect({
		path: target.pathname,
		status: target.searchParams.get('status'),
		period: target.searchParams.get('period'),
	}).toEqual({ path: '/query-log', status: 'blocked', period: '24h' });

	await blockedTile.tap();
	await expect(page).toHaveURL(/\/query-log\?/);
	const card = page.locator('main .results a.card').first();
	await expect(card).toBeVisible();
	await card.tap();
	const createRule = page
		.locator('main .top-row')
		.getByRole('button', { name: 'Regel erstellen', exact: true });
	await expect(createRule).toBeVisible();
	await createRule.tap();
	const dialog = page.getByRole('dialog');
	await expect(dialog).toBeVisible();
	const allow = dialog.getByRole('button', { name: 'Erlauben', exact: true });
	await expect(allow).toBeVisible();
	const allowBounds = await allow.evaluate((el) => {
		const rect = el.getBoundingClientRect();
		return {
			inside:
				rect.left >= 0 &&
				rect.top >= 0 &&
				rect.right <= window.innerWidth &&
				rect.bottom <= window.innerHeight,
			rect: `${rect.left.toFixed(1)},${rect.top.toFixed(1)},${rect.right.toFixed(1)},${rect.bottom.toFixed(1)}`,
			viewport: `${window.innerWidth}x${window.innerHeight}`,
		};
	});
	expect(allowBounds.inside, JSON.stringify(allowBounds)).toBe(true);
	await expect
		.poll(() =>
			page.evaluate(() => {
				const dialog = document.querySelector('[role="dialog"]');
				return dialog?.contains(document.activeElement) ?? false;
			}),
		)
		.toBe(true);
	const focusedTag = await page.evaluate(() => document.activeElement?.tagName);
	expect(focusedTag).not.toBe('INPUT');
});

test('menu: focus, inert main and Escape restoration', async ({ page }) => {
	await openRoute(page, '/dashboard');
	const menuButton = page.locator('button[aria-controls="sidebar-nav"]');
	const sidebar = page.locator('#sidebar-nav');
	const main = page.locator('main');
	await expect(menuButton).toBeVisible();
	await menuButton.tap();
	await expect
		.poll(() =>
			page.evaluate(() => document.querySelector('#sidebar-nav')?.contains(document.activeElement)),
		)
		.toBe(true);
	await expect.poll(() => main.evaluate((el) => (el as HTMLElement).inert)).toBe(true);
	await page.keyboard.press('Escape');
	await expect(sidebar).toBeHidden();
	await expect(menuButton).toBeFocused();
	await expect.poll(() => main.evaluate((el) => (el as HTMLElement).inert)).toBe(false);
});

test('/settings/config: backup retention label wraps to at most three lines', async ({ page }) => {
	await openRoute(page, '/settings/config');
	const label = page.getByText('So viele Backups behalten', { exact: true });
	await expect(label).toBeVisible();
	const metrics = await label.evaluate((el) => {
		const range = document.createRange();
		range.selectNodeContents(el);
		const tops = [...range.getClientRects()]
			.filter((rect) => rect.width > 0 && rect.height > 0)
			.map((rect) => Math.round(rect.top * 10) / 10);
		const rect = el.getBoundingClientRect();
		return {
			lines: new Set(tops).size,
			height: rect.height,
			lineHeight: getComputedStyle(el).lineHeight,
			width: rect.width,
		};
	});
	expect(metrics.lines, JSON.stringify(metrics)).toBeLessThanOrEqual(3);
});
