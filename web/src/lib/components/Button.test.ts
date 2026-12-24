// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { createRawSnippet } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import Button from './Button.svelte';

afterEach(() => cleanup());

const children = createRawSnippet(() => ({
	render: () => 'Save',
}));

describe('Button', () => {
	it('renders the default secondary variant and fires onclick', async () => {
		const user = userEvent.setup();
		const onclick = vi.fn();
		render(Button, { props: { onclick, children } });

		const button = screen.getByRole('button', { name: 'Save' });
		expect(button).toHaveClass('btn', 'secondary');
		await user.click(button);
		expect(onclick).toHaveBeenCalledTimes(1);
	});

	it('applies the requested variant class', () => {
		render(Button, { props: { variant: 'danger', children } });
		expect(screen.getByRole('button', { name: 'Save' })).toHaveClass('danger');
	});

	it.each(['primary', 'secondary', 'danger', 'tinted', 'plain'] as const)(
		'renders the %s variant',
		(variant) => {
			const view = render(Button, { props: { variant, children } });
			expect(screen.getByRole('button', { name: 'Save' })).toHaveClass(variant);
			view.unmount();
		},
	);

	it('keeps an externally passed disabled state', () => {
		render(Button, { props: { disabled: true, children } });
		expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
	});

	it('disables, marks busy and shows a spinner while loading', async () => {
		const user = userEvent.setup();
		const onclick = vi.fn();
		const view = render(Button, { props: { loading: true, onclick, children } });

		const button = screen.getByRole('button', { name: 'Save' });
		expect(button).toBeDisabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.spinner')).not.toBeNull();

		await user.click(button);
		expect(onclick).not.toHaveBeenCalled();

		await view.rerender({ loading: false, onclick, children });
		expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Save' })).not.toHaveAttribute('aria-busy');
	});
});
