<script lang="ts">
	import { resolve } from '$app/paths';
	import Icon from './Icon.svelte';
	import type { IconName } from './icons';
	import { m } from '$lib/paraglide/messages';
	import { isActivePath, type StaticRouteId } from '$lib/nav';

	interface Tab {
		path: StaticRouteId;
		label: () => string;
		icon: IconName;
	}

	interface Props {
		/** Route path of the current screen; the matching tab gets aria-current. */
		currentPath: string;
		/** Active alert count, shared with the Sidebar; badges the Alerts tab. */
		alertCount?: number;
		/** Drawer state, reflected as aria-expanded on the More button. */
		moreExpanded?: boolean;
		/** Element id the More button controls (the sidebar drawer). */
		moreControls?: string;
		/** Opens the drawer with the full (role-gated) navigation. */
		onmore?: () => void;
		/** Bound to the More button so the shell can return focus to it. */
		moreButton?: HTMLButtonElement;
	}

	let {
		currentPath,
		alertCount = 0,
		moreExpanded = false,
		moreControls,
		onmore,
		moreButton = $bindable(),
	}: Props = $props();

	/** Viewer-visible top-level sections; the More tab covers the rest. */
	const tabs: Tab[] = [
		{ path: '/dashboard', label: () => m.nav_dashboard(), icon: 'grid' },
		{ path: '/query-log', label: () => m.nav_queries(), icon: 'download' },
		{ path: '/alerts', label: () => m.nav_alerts(), icon: 'bell' },
	];

	const moreCurrent = $derived(!tabs.some((tab) => isActivePath(tab.path, currentPath)));
</script>

<nav class="tab-bar" aria-label={m.tab_bar_label()}>
	{#each tabs as tab (tab.path)}
		<a
			class="tab"
			href={resolve(tab.path as '/')}
			aria-current={isActivePath(tab.path, currentPath) ? 'page' : undefined}
		>
			<span class="tab-icon"><Icon name={tab.icon} /></span>
			<span class="tab-label">{tab.label()}</span>
			{#if tab.path === '/alerts' && alertCount > 0}
				<span class="tab-badge">{alertCount}</span>
			{/if}
		</a>
	{/each}
	<button
		type="button"
		class="tab"
		aria-current={moreCurrent ? 'page' : undefined}
		aria-expanded={moreExpanded}
		aria-controls={moreControls}
		bind:this={moreButton}
		onclick={() => onmore?.()}
	>
		<span class="tab-icon"><Icon name="more" /></span>
		<span class="tab-label">{m.nav_more()}</span>
	</button>
</nav>

<style>
	.tab-bar {
		position: fixed;
		inset: auto 0 0;
		z-index: 10;
		display: flex;
		padding-bottom: env(safe-area-inset-bottom);
		background: var(--material-bg);
		backdrop-filter: var(--material-blur);
		-webkit-backdrop-filter: var(--material-blur);
		border-top: 1px solid var(--separator);
	}

	.tab {
		position: relative;
		display: flex;
		flex: 1 1 0;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: 0.1875rem;
		min-width: 3.5rem;
		min-height: 3rem;
		padding: 0.25rem 0.5rem;
		border: 0;
		background: none;
		color: var(--label-2);
		font-size: 0.6875rem;
		font-weight: 500;
		line-height: 1.2;
		text-decoration: none;
		-webkit-tap-highlight-color: transparent;
	}

	.tab[aria-current='page'] {
		color: var(--accent);
	}

	.tab-icon {
		display: inline-flex;
	}

	.tab-label {
		max-width: 100%;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.tab-badge {
		position: absolute;
		top: 0.1875rem;
		/* On the trailing edge of the tab icon, as in iOS tab badges. */
		left: calc(50% + 0.6875rem);
		min-width: 1.0625rem;
		padding: 0 0.25rem;
		border-radius: 999px;
		background: var(--danger);
		color: var(--on-accent);
		font-size: 0.6875rem;
		font-weight: 600;
		line-height: 1.125rem;
		text-align: center;
	}

	/* Persistent sidebar from 55rem: the tab bar hands navigation over to it. */
	@media (min-width: 55rem) {
		.tab-bar {
			display: none;
		}
	}
</style>
