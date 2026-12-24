<script lang="ts">
	import Icon from './Icon.svelte';
	import type { IconName } from './icons';

	interface Props {
		label: string;
		value: string | number;
		unit?: string;
		/** Already-resolved URL; renders the tile as a link. */
		href?: string;
		/** Semantic accent; always shown with an icon and the translated toneLabel. */
		tone?: 'ok' | 'danger';
		toneLabel?: string;
	}

	let { label, value, unit, href, tone, toneLabel }: Props = $props();

	const toneIcon: Record<'ok' | 'danger', IconName> = {
		ok: 'check-circle',
		danger: 'x-circle',
	};
</script>

{#snippet content()}
	<span class="name">{label}</span>
	<span class="value num">
		{value}{#if unit}<span class="unit">{unit}</span>{/if}
	</span>
	{#if tone}
		<span class="tone">
			<Icon name={toneIcon[tone]} size="0.875rem" strokeWidth={2} />
			{#if toneLabel}<span>{toneLabel}</span>{/if}
		</span>
	{/if}
{/snippet}

{#if href}
	<!-- `href` is already resolve()'d by the caller. -->
	<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
	<a class="tile" class:ok={tone === 'ok'} class:danger={tone === 'danger'} {href}>
		{@render content()}
	</a>
{:else}
	<div class="tile" class:ok={tone === 'ok'} class:danger={tone === 'danger'}>
		{@render content()}
	</div>
{/if}

<style>
	.tile {
		display: flex;
		flex-direction: column;
		gap: 0.625rem;
		min-width: 0;
		padding: 1rem;
		background: var(--surface);
		border: 1px solid var(--separator);
		border-radius: var(--r-card);
		box-shadow: var(--shadow);
		color: var(--label);
		text-decoration: none;
		transition:
			background-color var(--duration-fast) var(--ease),
			transform var(--duration-fast) var(--ease);
	}

	a.tile:hover {
		background: var(--surface-2);
	}

	a.tile:active {
		transform: scale(0.98);
	}

	@media (prefers-reduced-motion: reduce) {
		a.tile:active {
			transform: none;
		}
	}

	.name {
		font-size: 0.84375rem;
		color: var(--label-2);
		overflow-wrap: anywhere;
	}

	.value {
		font-size: 1.875rem;
		font-weight: 700;
		line-height: 1.05;
		letter-spacing: -0.03em;
		overflow-wrap: anywhere;
	}

	.unit {
		margin-inline-start: 0.125rem;
		font-size: 0.9375rem;
		font-weight: 600;
		letter-spacing: 0;
		color: var(--label-2);
	}

	.tone {
		display: inline-flex;
		align-items: center;
		gap: 0.3125rem;
		font-size: 0.78125rem;
		font-weight: 500;
		color: var(--label-3);
	}

	.tile.ok .tone {
		color: var(--ok);
	}

	.tile.danger .tone,
	.tile.danger .value {
		/* danger-fill is darker than --danger and clears 4.5:1 on surface. */
		color: var(--danger-fill);
	}

	.num {
		font-variant-numeric: tabular-nums;
	}
</style>
