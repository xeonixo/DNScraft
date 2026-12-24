<script lang="ts">
	import { tick, type Snippet } from 'svelte';
	import CommandPalette from './CommandPalette.svelte';
	import Sidebar from './Sidebar.svelte';
	import TabBar from './TabBar.svelte';
	import Toolbar from './Toolbar.svelte';
	import { m } from '$lib/paraglide/messages';
	import type { Role } from '$lib/nav';

	interface Props {
		title: string;
		currentPath: string;
		role?: Role;
		actions?: Snippet;
		children: Snippet;
	}

	let { title, currentPath, role = 'viewer', actions, children }: Props = $props();

	const SIDEBAR_ID = 'sidebar-nav';
	let navOpen = $state(false);
	let alertCount = $state(0);
	let moreButton: HTMLButtonElement | undefined = $state();

	async function closeNav(restoreFocus: boolean): Promise<void> {
		navOpen = false;
		if (!restoreFocus) return;
		await tick();
		moreButton?.focus();
	}

	async function toggleNav(): Promise<void> {
		if (navOpen) {
			await closeNav(true);
			return;
		}
		navOpen = true;
		await tick();
		const nav = document.getElementById(SIDEBAR_ID);
		const target =
			nav?.querySelector<HTMLElement>('a[aria-current]') ?? nav?.querySelector<HTMLElement>('a');
		target?.focus();
	}

	function onkeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape' && navOpen) void closeNav(true);
	}
</script>

<svelte:window {onkeydown} />

<div class="app">
	<Sidebar
		id={SIDEBAR_ID}
		{currentPath}
		{role}
		open={navOpen}
		onnavigate={() => void closeNav(false)}
		bind:alertCount
	/>

	{#if navOpen}
		<button
			type="button"
			class="scrim"
			aria-label={m.nav_menu_close()}
			onclick={() => void closeNav(true)}
		></button>
	{/if}

	<main class="main" inert={navOpen}>
		<Toolbar {title} {actions} />
		<div class="content">
			{@render children()}
		</div>
		<TabBar
			{currentPath}
			{alertCount}
			moreExpanded={navOpen}
			moreControls={SIDEBAR_ID}
			onmore={() => void toggleNav()}
			bind:moreButton
		/>
	</main>
	<CommandPalette {role} />
</div>

<style>
	.app {
		display: flex;
		min-height: 100dvh;
	}

	.main {
		display: flex;
		flex: 1 1 auto;
		flex-direction: column;
		min-width: 0;
	}

	.content {
		display: flex;
		flex-direction: column;
		gap: var(--gap-stack);
		box-sizing: border-box;
		width: 100%;
		max-width: 105rem;
		margin-inline: auto;
		padding: 1.25rem;
	}

	.scrim {
		position: fixed;
		inset: 0;
		z-index: 39;
		padding: 0;
		border: 0;
		background: var(--scrim);
		cursor: pointer;
	}

	/* Compact width: content gutter 16px; wide: 20px (gap comes from --gap-stack).
	   The fixed tab bar (3rem + safe area) must never cover content. */
	@media (max-width: 54.99rem) {
		.content {
			padding: 1rem;
			padding-bottom: calc(4.5rem + env(safe-area-inset-bottom));
		}
	}
</style>
