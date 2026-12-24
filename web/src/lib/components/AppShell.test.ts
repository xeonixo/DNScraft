// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { createRawSnippet } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import AppShell from './AppShell.svelte';
import { m } from '$lib/paraglide/messages';

afterEach(() => cleanup());

const content = createRawSnippet(() => ({ render: () => '<p>Screen body</p>' }));

function setup() {
	render(AppShell, { props: { title: 'Dashboard', currentPath: '/dashboard', children: content } });
	// The More tab replaces the hamburger button below 55rem and opens the drawer; jsdom
	// applies no media queries, so it renders regardless of width. Its label names it.
	return screen.getByRole('button', { name: m.nav_more() });
}

describe('AppShell drawer', () => {
	it('sets aria-expanded and aria-controls on the More tab when the drawer opens and closes', async () => {
		const user = userEvent.setup();
		const more = setup();
		const main = document.querySelector('main');
		expect(more).toHaveAttribute('aria-expanded', 'false');
		expect(more).toHaveAttribute('aria-controls', 'sidebar-nav');

		await user.click(more);
		expect(more).toHaveAttribute('aria-expanded', 'true');
		expect(document.getElementById('sidebar-nav')).toHaveClass('open');
		await waitFor(() =>
			expect(document.querySelector('#sidebar-nav a[aria-current]')).toHaveFocus(),
		);
		expect(main).toHaveProperty('inert', true);

		await user.click(screen.getByRole('button', { name: 'Close menu' }));
		expect(more).toHaveAttribute('aria-expanded', 'false');
		expect(document.getElementById('sidebar-nav')).not.toHaveClass('open');
		await waitFor(() => expect(main).toHaveProperty('inert', false));
	});

	it('closes on Escape and returns focus to the More tab', async () => {
		const user = userEvent.setup();
		const more = setup();
		const main = document.querySelector('main');

		await user.click(more);
		await waitFor(() =>
			expect(document.querySelector('#sidebar-nav a[aria-current]')).toHaveFocus(),
		);
		await user.keyboard('{Escape}');
		await waitFor(() => expect(more).toHaveFocus());
		expect(more).toHaveAttribute('aria-expanded', 'false');
		expect(main).toHaveProperty('inert', false);
	});

	it('renders the title in the toolbar heading and the screen body', () => {
		setup();
		expect(screen.getByRole('heading', { level: 1, name: 'Dashboard' })).toHaveAttribute(
			'tabindex',
			'-1',
		);
		expect(screen.getByText('Screen body')).toBeInTheDocument();
	});

	it('renders the tab bar with the current tab marked', () => {
		setup();
		expect(screen.getByRole('navigation', { name: m.tab_bar_label() })).toBeInTheDocument();
		expect(screen.getByRole('link', { name: m.nav_dashboard() })).toHaveAttribute(
			'aria-current',
			'page',
		);
	});
});
