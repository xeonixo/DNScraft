<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { HTMLButtonAttributes } from 'svelte/elements';

	interface Props extends HTMLButtonAttributes {
		variant?: 'primary' | 'secondary' | 'danger' | 'tinted' | 'plain';
		/** Shows a spinner, disables the button and sets aria-busy while an action runs. */
		loading?: boolean;
		children: Snippet;
	}

	let {
		variant = 'secondary',
		loading = false,
		type = 'button',
		class: className = '',
		disabled = false,
		children,
		...rest
	}: Props = $props();
</script>

<button
	{type}
	class="btn {variant} {className}"
	disabled={disabled || loading}
	aria-busy={loading ? 'true' : undefined}
	{...rest}
>
	{#if loading}
		<span class="spinner" aria-hidden="true"></span>
	{/if}
	{@render children()}
</button>

<style>
	.btn {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: 0.375rem;
		min-width: 2.75rem;
		min-height: var(--control-h);
		padding: 0.4375rem var(--control-px);
		border: 1px solid transparent;
		border-radius: var(--r-ctl);
		font: inherit;
		font-size: 0.9375rem;
		font-weight: 600;
		text-decoration: none;
		cursor: pointer;
		transition:
			opacity var(--duration-fast) var(--ease),
			transform var(--duration-fast) var(--ease),
			background-color var(--duration-fast) var(--ease);
	}

	/* Press state (HIG buttons: always include one) and hover refinement for pointers. */
	.btn:not(:disabled):active {
		opacity: 0.6;
		transform: scale(0.97);
	}

	.btn:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	.btn:disabled {
		opacity: 0.35;
		cursor: not-allowed;
	}

	.primary {
		background: var(--accent-solid);
		color: var(--on-accent);
	}

	.secondary {
		background: var(--surface-2);
		border-color: var(--separator);
		color: var(--label);
	}

	.danger {
		background: var(--danger-fill);
		color: var(--on-accent);
	}

	.tinted {
		background: var(--accent-fill);
		color: var(--accent);
	}

	.plain {
		background: transparent;
		color: var(--accent);
	}

	@media (pointer: fine) {
		.btn:not(:disabled):hover {
			opacity: 0.85;
		}

		.plain:not(:disabled):hover {
			text-decoration: underline;
		}
	}

	/* Pure-CSS activity indicator (HIG buttons: display one while an action runs). */
	.spinner {
		flex: 0 0 auto;
		width: 1em;
		height: 1em;
		border: 0.125em solid currentColor;
		border-right-color: transparent;
		border-radius: 50%;
		animation: btn-spin 0.7s linear infinite;
	}

	@keyframes btn-spin {
		to {
			transform: rotate(1turn);
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.btn:not(:disabled):active {
			transform: none;
		}
	}
</style>
