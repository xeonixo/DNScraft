<script lang="ts">
	import type { Snippet } from 'svelte';
	import Icon from './Icon.svelte';
	import { m } from '$lib/paraglide/messages';
	import { resolveTheme, setTheme, theme } from '$lib/theme';

	interface Props {
		title: string;
		/** Trailing page actions, such as the primary action of the screen. */
		actions?: Snippet;
	}

	let { title, actions }: Props = $props();

	const shown = $derived(resolveTheme($theme));

	function toggleTheme(): void {
		setTheme(shown === 'dark' ? 'light' : 'dark');
	}
</script>

<header class="toolbar">
	<h1 id="page-title" tabindex="-1">{title}</h1>
	<div class="spacer"></div>
	<div class="actions">
		{#if actions}
			{@render actions()}
		{/if}
		<button
			type="button"
			class="icon-btn"
			aria-label={m.theme_toggle_label()}
			onclick={toggleTheme}
		>
			<Icon name={shown === 'dark' ? 'moon' : 'sun'} />
		</button>
	</div>
</header>

<style>
	.toolbar {
		position: sticky;
		top: 0;
		z-index: 5;
		display: flex;
		align-items: center;
		gap: 0.75rem;
		padding: calc(0.875rem + env(safe-area-inset-top)) 1.25rem 0.75rem;
		background: var(--material-bg);
		backdrop-filter: var(--material-blur);
		-webkit-backdrop-filter: var(--material-blur);
		border-bottom: 1px solid var(--separator);
	}

	h1 {
		min-width: 0;
		margin: 0;
		overflow: hidden;
		font-size: 1.375rem;
		font-weight: 700;
		letter-spacing: -0.02em;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	h1:focus {
		outline: none;
	}

	.spacer {
		flex: 1 1 auto;
	}

	.actions {
		display: flex;
		align-items: center;
		gap: 0.5rem;
	}

	.icon-btn {
		display: grid;
		place-items: center;
		min-width: 2.75rem;
		min-height: 2.75rem;
		border: 1px solid var(--separator);
		border-radius: var(--r-ctl);
		background: var(--surface);
		color: var(--label);
		cursor: pointer;
	}

	.icon-btn:hover {
		background: var(--surface-2);
	}

	/* Compact-first: below 55rem navigation lives in the bottom tab bar. */
	@media (max-width: 54.99rem) {
		.toolbar {
			gap: 0.5rem;
			padding: calc(0.375rem + env(safe-area-inset-top)) 0.75rem 0.375rem;
		}

		h1 {
			font-size: 1.0625rem;
		}
	}
</style>
