import { chromium } from '@playwright/test';
import { mkdirSync } from 'node:fs';

const BASE = 'http://127.0.0.1:4173';
const OUT = 'screenshots';
mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch({ channel: 'chrome' });

async function makeContext(theme, viewport) {
	const ctx = await browser.newContext({ viewport, deviceScaleFactor: 2 });
	await ctx.addInitScript((t) => localStorage.setItem('dnscraft_theme', t), theme);
	return ctx;
}

async function login(page) {
	await page.goto(`${BASE}/login`);
	await page.getByLabel(/username|benutzername/i).fill('admin');
	await page.getByLabel(/password|passwort/i).fill('any');
	await page
		.locator('form')
		.getByRole('button', { name: /sign in|anmelden/i })
		.click();
	await page.waitForURL(`${BASE}/dashboard`);
	await page.getByRole('heading', { level: 1 }).waitFor();
}

const shots = [];

// --- Desktop light (1440x900) ---
{
	const ctx = await makeContext('light', { width: 1440, height: 900 });
	const page = await ctx.newPage();
	await login(page);
	await page.waitForTimeout(800);
	await page.screenshot({ path: `${OUT}/01-desktop-dashboard-light.png` });

	await page.goto(`${BASE}/query-log`);
	await page.waitForTimeout(1200);
	await page.screenshot({ path: `${OUT}/02-desktop-querylog-light.png` });

	await page.goto(`${BASE}/alerts`);
	await page.waitForTimeout(800);
	await page.screenshot({ path: `${OUT}/03-desktop-alerts-light.png` });
	await ctx.close();
}

// --- Desktop dark ---
{
	const ctx = await makeContext('dark', { width: 1440, height: 900 });
	const page = await ctx.newPage();
	await login(page);
	await page.waitForTimeout(800);
	await page.screenshot({ path: `${OUT}/04-desktop-dashboard-dark.png` });
	await ctx.close();
}

// --- Mobile light (iPhone 14: 390x844, dpr 3) ---
{
	const ctx = await makeContext('light', { width: 390, height: 844 });
	const page = await ctx.newPage();
	await login(page);
	await page.waitForTimeout(800);
	await page.screenshot({ path: `${OUT}/05-mobile-dashboard-light.png` });

	await page.goto(`${BASE}/query-log`);
	await page.waitForTimeout(1200);
	await page.screenshot({ path: `${OUT}/06-mobile-querylog-light.png` });

	// More-Tab öffnet die Sidebar-Drawer
	await page.getByRole('button', { name: /mehr|more/i }).click();
	await page.waitForTimeout(500);
	await page.screenshot({ path: `${OUT}/07-mobile-drawer-light.png` });
	await ctx.close();
}

// --- Mobile dark ---
{
	const ctx = await makeContext('dark', { width: 390, height: 844 });
	const page = await ctx.newPage();
	await login(page);
	await page.waitForTimeout(800);
	await page.screenshot({ path: `${OUT}/08-mobile-dashboard-dark.png` });

	// Query-Log dunkel + Filter-Sheet mit Grabber
	await page.goto(`${BASE}/query-log`);
	await page.waitForTimeout(1200);
	await page.screenshot({ path: `${OUT}/09-mobile-querylog-dark.png` });

	const filterBtn = page.getByRole('button', { name: /filter/i }).first();
	if (await filterBtn.isVisible().catch(() => false)) {
		await filterBtn.click();
		await page.waitForTimeout(700);
		await page.screenshot({ path: `${OUT}/10-mobile-sheet-dark.png` });
	}
	await ctx.close();
}

console.log('DONE', shots.length);
await browser.close();
