// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import TabBar from './TabBar.svelte';
import { m } from '$lib/paraglide/messages';

afterEach(() => cleanup());

describe('TabBar', () => {
	it('renders the three tab links and the More tab with labels', () => {
		render(TabBar, { props: { currentPath: '/dashboard' } });
		expect(screen.getByRole('navigation', { name: m.tab_bar_label() })).toBeInTheDocument();
		expect(screen.getByRole('link', { name: m.nav_dashboard() })).toHaveAttribute(
			'href',
			'/dashboard',
		);
		expect(screen.getByRole('link', { name: m.nav_queries() })).toHaveAttribute(
			'href',
			'/query-log',
		);
		expect(screen.getByRole('link', { name: m.nav_alerts() })).toHaveAttribute('href', '/alerts');
		expect(screen.getByRole('button', { name: m.nav_more() })).toBeInTheDocument();
	});

	it('marks only the current tab with aria-current', () => {
		const { container } = render(TabBar, { props: { currentPath: '/query-log' } });
		const current = container.querySelectorAll('[aria-current="page"]');
		expect(current).toHaveLength(1);
		expect(current[0]).toHaveAttribute('href', '/query-log');
	});

	it('keeps a tab current on sub-paths of its section', () => {
		render(TabBar, { props: { currentPath: '/query-log/abc123' } });
		expect(screen.getByRole('link', { name: m.nav_queries() })).toHaveAttribute(
			'aria-current',
			'page',
		);
	});

	it('marks the More tab current when no tab matches the route', () => {
		render(TabBar, { props: { currentPath: '/zones' } });
		expect(screen.getByRole('button', { name: m.nav_more() })).toHaveAttribute(
			'aria-current',
			'page',
		);
	});

	it('shows the alert count badge on the Alerts tab', () => {
		const { container } = render(TabBar, {
			props: { currentPath: '/dashboard', alertCount: 3 },
		});
		expect(container.querySelector('.tab-badge')?.textContent).toBe('3');
	});

	it('hides the badge when there are no alerts', () => {
		const { container } = render(TabBar, {
			props: { currentPath: '/dashboard', alertCount: 0 },
		});
		expect(container.querySelector('.tab-badge')).toBeNull();
	});

	it('reflects the drawer state on the More button', () => {
		const { rerender } = render(TabBar, {
			props: { currentPath: '/dashboard', moreExpanded: false, moreControls: 'sidebar-nav' },
		});
		const more = screen.getByRole('button', { name: m.nav_more() });
		expect(more).toHaveAttribute('aria-expanded', 'false');
		expect(more).toHaveAttribute('aria-controls', 'sidebar-nav');

		rerender({ moreExpanded: true });
		expect(more).toHaveAttribute('aria-expanded', 'true');
	});

	it('opens the drawer when the More tab is activated', async () => {
		const user = userEvent.setup();
		const onmore = vi.fn();
		render(TabBar, { props: { currentPath: '/dashboard', onmore } });
		await user.click(screen.getByRole('button', { name: m.nav_more() }));
		expect(onmore).toHaveBeenCalledTimes(1);
	});
});
