// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Page from './+page.svelte';
import type { QueryRecord } from '$lib/api/query-log';
import { endSession, setPrincipal } from '$lib/auth/state.svelte';
import { live } from '$lib/live.svelte';
import { m } from '$lib/paraglide/messages';

const pageState = vi.hoisted(() => ({
	params: { id: 'q1' } as Record<string, string>,
	search: '',
}));
vi.mock('$app/state', () => ({
	page: {
		get url() {
			return new URL(`http://localhost/query-log/${pageState.params.id}${pageState.search}`);
		},
		get params() {
			return pageState.params;
		},
	},
}));

const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
const ok = (data: unknown): Response => json(200, { data });
const fail = (status: number, code: string): Response => json(status, { error: { code } });

type Handler = (init: RequestInit) => Response;

let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;
let handlers: Record<string, Handler>;

function serve(overrides: Record<string, Handler> = {}): void {
	handlers = { ...overrides };
	fetchMock.mockImplementation(async (input, init) => {
		const path = new URL(String(input), 'http://localhost').pathname;
		const handler = handlers[`${init?.method ?? 'GET'} ${path}`];
		return handler ? handler(init ?? {}) : fail(404, 'control_api.not_found');
	});
}

function record(overrides: Partial<QueryRecord> = {}): QueryRecord {
	return {
		id: 'q1',
		node_id: 'node1',
		listener_id: 'lan-udp',
		protocol: 'doh',
		source_ip: '192.0.2.0',
		source_ip_truncated: true,
		client_id: 'iphone-k7q2x9',
		client: {
			id: 'c1',
			display_name: 'iPhone',
			source: 'unifi',
			macs: ['aa:bb:cc:dd:ee:ff'],
			vlan_id: 40,
			vlan_name: 'IoT',
			local_domain: null,
		},
		query: { name: 'ads.example.com', type: 'A', class: 'IN' },
		view_id: 'lan',
		profile_id: 'default',
		filter_set: 'default',
		selection: { cause: 'subnet', prefix: '192.0.2.0/24' },
		steps: [
			{
				stage: 'select',
				verdict: 'selected',
				selection: { cause: 'subnet', prefix: '192.0.2.0/24' },
			},
			{ stage: 'local_view', verdict: 'answered' },
			{ stage: 'filter_qname', verdict: 'blocked' },
		],
		answer_source: 'filter_block',
		filter: {
			reason: 'list',
			block_mode: 'nxdomain',
			rule_text: '||ads.example.com^',
			list_id: 'adguard-dns-filter',
			important: false,
		},
		dnssec: null,
		forward_zone: null,
		rcode: 'NXDOMAIN',
		answer_size: 0,
		timings: { select_us: 2000, filter_us: 8000, resolve_us: 0, total_us: 10000 },
		time: '2026-10-27T12:00:00.000000Z',
		...overrides,
	};
}

beforeEach(() => {
	fetchMock = vi.fn<typeof fetch>();
	vi.stubGlobal('fetch', fetchMock);
	endSession();
	setPrincipal({ role: 'admin', actorId: 'alice', actorType: 'user', csrfToken: 'tok' });
	pageState.params = { id: 'q1' };
	pageState.search = '';
	live.message = '';
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('why blocked view', () => {
	it('renders the decision steps in order', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => ok(record()) });
		render(Page);

		const steps = await screen.findAllByRole('listitem');
		expect(steps).toHaveLength(3);
		expect(steps.map((step) => step.querySelector('.index')?.textContent)).toEqual(['1', '2', '3']);
		expect(steps[0]).toHaveTextContent(m.querylog_stage_select());
		expect(steps[1]).toHaveTextContent(m.querylog_stage_local_view());
		expect(steps[2]).toHaveTextContent(m.querylog_stage_filter_qname());
	});

	it('shows the matching rule and its list in mono text', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => ok(record()) });
		render(Page);

		expect(await screen.findByText('||ads.example.com^')).toHaveClass('mono');
		expect(screen.getByText('adguard-dns-filter')).toHaveClass('mono');
		expect(screen.getByText(m.querylog_provenance_list())).toBeInTheDocument();
	});

	it('labels a Client-ID pin as assigned via Client ID, not as a subnet', async () => {
		serve({
			'GET /api/v1/query-log/q1': () =>
				ok(
					record({
						view_id: 'unterwegs',
						selection: { cause: 'client_id' },
						steps: [{ stage: 'select', verdict: 'selected', selection: { cause: 'client_id' } }],
					}),
				),
		});
		render(Page);

		// The row and the decision step both name the cause.
		expect((await screen.findAllByText(m.querylog_cause_client_id())).length).toBeGreaterThan(0);
	});

	it('shows the Unicode name with the ASCII form available', async () => {
		serve({
			'GET /api/v1/query-log/q1': () =>
				ok(record({ query: { name: 'xn--bcher-kva.example', type: 'A', class: 'IN' } })),
		});
		render(Page);

		expect(await screen.findByText('bücher.example')).toBeInTheDocument();
		expect(screen.getByText('xn--bcher-kva.example')).toBeInTheDocument();
	});

	it('neutralises control characters in a rule text and expands long values', async () => {
		const longRule = `||${'a'.repeat(300)}^`;
		serve({
			'GET /api/v1/query-log/q1': () =>
				ok(
					record({
						filter: {
							reason: 'custom',
							block_mode: 'nxdomain',
							rule_text: `bad\u0000rule‮${longRule}`,
							list_id: null,
							important: true,
						},
					}),
				),
		});
		render(Page);

		expect(await screen.findByText(/bad�rule�\|\|a+…/)).toBeInTheDocument();
		expect(screen.getByText(m.querylog_show_full())).toBeInTheDocument();
	});

	it('marks the decisive step and keeps the chain order', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => ok(record()) });
		render(Page);

		const steps = await screen.findAllByRole('listitem');
		expect(steps[2]).toHaveClass('decisive');
		expect(steps[2]).toHaveTextContent(m.querylog_step_decisive());
		expect(steps[0]).not.toHaveClass('decisive');
	});

	it('hides the list row for a rule without a list', async () => {
		serve({
			'GET /api/v1/query-log/q1': () =>
				ok(
					record({
						filter: {
							reason: 'custom',
							block_mode: 'nxdomain',
							rule_text: '||ads.example.com^',
							list_id: null,
							important: false,
						},
					}),
				),
		});
		render(Page);

		await screen.findByText('||ads.example.com^');
		expect(screen.queryByText(m.querylog_row_list())).not.toBeInTheDocument();
	});

	it('hides admin actions from a viewer', async () => {
		setPrincipal({ role: 'viewer', actorId: 'bob', actorType: 'user', csrfToken: 'tok' });
		serve({ 'GET /api/v1/query-log/q1': () => ok(record()) });
		render(Page);

		await screen.findByText('ads.example.com');
		expect(
			screen.queryByRole('button', { name: m.querylog_rule_create() }),
		).not.toBeInTheDocument();
	});

	it('answers a missing record with the unavailable state', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => fail(404, 'control_api.not_found') });
		render(Page);

		expect(await screen.findByText(m.querylog_unavailable_title())).toBeInTheDocument();
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
	});
});

const filterSet = (overrides: Record<string, unknown> = {}) => ({
	id: 'default',
	name: 'Standard',
	lists: [],
	custom_rules: '',
	services: [],
	block_mode: 'refused',
	...overrides,
});
const sets =
	(...rows: ReturnType<typeof filterSet>[]): Handler =>
	() =>
		ok({ filter_sets: rows });
const savedAllow = (): Handler => () => ok({ version: 2, filter_set: filterSet(), created: false });
const allowedRecord = () => record({ filter: null, rcode: 'NOERROR' });

describe('temporary allow', () => {
	it('confirms the domain and announces the new expiry', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet()),
			'POST /api/v1/filtering/temporary-allows': () =>
				ok({
					domain: 'ads.example.com',
					include_subdomains: false,
					created_at: '2026-10-27T12:00:00Z',
					expires_at: '2026-10-27T12:05:00Z',
					filter_set_id: 'default',
				}),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		expect(within(dialog).getByRole('textbox', { name: m.querylog_allow_domain() })).toHaveValue(
			'ads.example.com',
		);
		await user.click(within(dialog).getByRole('button', { name: m.querylog_allow_confirm() }));

		await waitFor(() => expect(live.message).toContain('ads.example.com'));
		const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
		expect(JSON.parse(String(post?.[1]?.body))).toEqual({
			domain: 'ads.example.com',
			include_subdomains: false,
			duration: 'PT5M',
			filter_set_id: 'default',
		});
	});

	it('explains that the node lacks temporary allows on 404', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet()),
			'POST /api/v1/filtering/temporary-allows': () => fail(404, 'control_api.not_found'),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		await user.click(within(dialog).getByRole('button', { name: m.querylog_allow_confirm() }));

		expect(await within(dialog).findByText(m.querylog_allow_unavailable())).toBeInTheDocument();
	});
});

describe('rule sheet', () => {
	it('opens on the opposite of a blocked verdict and hides the picker for one set', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet()),
		});
		render(Page);

		await userEvent
			.setup()
			.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		expect(
			within(dialog).getByRole('radio', { name: m.querylog_rule_action_allow() }),
		).toBeChecked();
		expect(
			within(dialog).getByRole('radio', { name: m.querylog_rule_action_block() }),
		).not.toBeChecked();
		expect(within(dialog).queryByRole('combobox')).not.toBeInTheDocument();
	});

	it('defaults an allowed query to a block', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(allowedRecord()),
			'GET /api/v1/filter-sets': sets(filterSet()),
		});
		render(Page);

		await userEvent
			.setup()
			.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		expect(
			within(dialog).getByRole('radio', { name: m.querylog_rule_action_block() }),
		).toBeChecked();
	});

	it('writes a permanent allow as a new line of the filter set', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet({ custom_rules: '||tracker.example^' })),
			'PUT /api/v1/filter-sets': savedAllow(),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		await user.click(within(dialog).getByRole('radio', { name: m.querylog_rule_permanent() }));
		await user.click(
			within(dialog).getByRole('button', { name: m.querylog_rule_confirm_allow_permanent() }),
		);

		await waitFor(() =>
			expect(live.message).toBe(
				m.querylog_rule_saved({ rule: '@@|ads.example.com^', set: 'Standard' }),
			),
		);
		const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
		expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({
			id: 'default',
			custom_rules: '||tracker.example^\n@@|ads.example.com^',
		});
		expect(screen.getByRole('link', { name: m.querylog_rule_view() })).toBeInTheDocument();
	});

	it('blocks permanently without touching the temporary endpoint', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(allowedRecord()),
			'GET /api/v1/filter-sets': sets(filterSet()),
			'PUT /api/v1/filter-sets': savedAllow(),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		within(dialog).getByRole('switch', { name: m.querylog_allow_subdomains() }).focus();
		await user.keyboard(' ');
		await user.click(within(dialog).getByRole('button', { name: m.querylog_rule_confirm_block() }));

		await waitFor(() => expect(live.message).toContain('||ads.example.com^'));
		const calls = fetchMock.mock.calls.map(([url]) => String(url));
		expect(calls.some((url) => url.includes('temporary-allows'))).toBe(false);
		const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
		expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({
			custom_rules: '||ads.example.com^',
		});
	});

	it('writes nothing when the exact rule already exists', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet({ custom_rules: '@@|ads.example.com^' })),
			'PUT /api/v1/filter-sets': savedAllow(),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		await user.click(within(dialog).getByRole('radio', { name: m.querylog_rule_permanent() }));
		await user.click(
			within(dialog).getByRole('button', { name: m.querylog_rule_confirm_allow_permanent() }),
		);

		await waitFor(() =>
			expect(live.message).toBe(
				m.querylog_rule_exists({ rule: '@@|ads.example.com^', set: 'Standard' }),
			),
		);
		expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(false);
	});

	it('preselects the set that decided the query when several exist', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record({ filter_set: 'kids' })),
			'GET /api/v1/filter-sets': sets(filterSet(), filterSet({ id: 'kids', name: 'Kinder' })),
		});
		render(Page);

		await userEvent
			.setup()
			.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		expect(within(dialog).getByRole('combobox', { name: m.querylog_row_filter_set() })).toHaveValue(
			'kids',
		);
	});

	it('disables a permanent rule when no filter set exists', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		await user.click(within(dialog).getByRole('radio', { name: m.querylog_rule_permanent() }));

		expect(
			within(dialog).getByRole('button', { name: m.querylog_rule_confirm_allow_permanent() }),
		).toBeDisabled();
		expect(within(dialog).getByText(m.querylog_rule_no_sets())).toBeInTheDocument();
	});
});

describe('editable rule name', () => {
	it('writes the edited, trimmed name as a temporary allow', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet()),
			'POST /api/v1/filtering/temporary-allows': () =>
				ok({
					domain: 'cdn.example.com',
					include_subdomains: false,
					created_at: '2026-10-27T12:00:00Z',
					expires_at: '2026-10-27T12:05:00Z',
					filter_set_id: 'default',
				}),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		const input = within(dialog).getByRole('textbox', { name: m.querylog_allow_domain() });
		expect(input).toHaveAttribute('autocomplete', 'off');
		expect(input).toHaveAttribute('spellcheck', 'false');
		await user.clear(input);
		await user.type(input, '  cdn.example.com ');
		await user.click(within(dialog).getByRole('button', { name: m.querylog_allow_confirm() }));

		await waitFor(() => expect(live.message).toContain('cdn.example.com'));
		const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
		expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({ domain: 'cdn.example.com' });
	});

	it('writes the edited name into the permanent rule', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet({ custom_rules: '' })),
			'PUT /api/v1/filter-sets': savedAllow(),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		const input = within(dialog).getByRole('textbox', { name: m.querylog_allow_domain() });
		await user.clear(input);
		await user.type(input, 'tracker.example');
		await user.click(within(dialog).getByRole('radio', { name: m.querylog_rule_permanent() }));
		await user.click(
			within(dialog).getByRole('button', { name: m.querylog_rule_confirm_allow_permanent() }),
		);

		await waitFor(() => expect(live.message).toContain('@@|tracker.example^'));
		const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
		expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({
			custom_rules: '@@|tracker.example^',
		});
	});

	it('blocks confirmation of an empty or invalid name', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(record()),
			'GET /api/v1/filter-sets': sets(filterSet()),
		});
		const user = userEvent.setup();
		render(Page);

		await user.click(await screen.findByRole('button', { name: m.querylog_rule_create() }));
		const dialog = await screen.findByRole('dialog');
		const input = within(dialog).getByRole('textbox', { name: m.querylog_allow_domain() });
		await user.clear(input);
		await user.click(within(dialog).getByRole('button', { name: m.querylog_allow_confirm() }));
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(within(dialog).getByText(m.rules_add_domain_empty())).toBeInTheDocument();

		await user.type(input, 'ads.example/x');
		await user.click(within(dialog).getByRole('button', { name: m.querylog_allow_confirm() }));
		expect(within(dialog).getByText(m.rules_add_domain_invalid())).toBeInTheDocument();
		expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
	});
});

const cnameRecord = () =>
	record({
		query: { name: 'metrics.example.test', type: 'A', class: 'IN' },
		filter: {
			reason: 'list',
			block_mode: 'nxdomain',
			rule_text: '||collect.example^',
			list_id: 'adguard-dns-filter',
			important: false,
		},
		steps: [
			{
				stage: 'cname_chain',
				verdict: 'resolved',
				hops: [
					{
						name: 'metrics.example.test',
						verdict: 'pass',
						rule_text: null,
						list_id: null,
						source: null,
						important: false,
					},
					{
						name: 'collect.example',
						verdict: 'blocked',
						rule_text: '||collect.example^',
						list_id: 'adguard-dns-filter',
						source: 'list',
						important: false,
					},
				],
				addresses: [],
			},
			{ stage: 'answer_chain', verdict: 'blocked' },
		],
	});

describe('CNAME chain', () => {
	it('lists every hop in order with its rule, marks the blocked one and says where it resolved', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => ok(cnameRecord()) });
		render(Page);

		const first = await screen.findByText('metrics.example.test', { selector: '.hop-name .value' });
		const hops = first.closest('.hops')!.querySelectorAll('.hop');
		expect(hops).toHaveLength(2);
		expect(hops[0]).toHaveTextContent(m.querylog_verdict_pass());
		expect(hops[0]).toHaveTextContent(m.querylog_cname_no_rule());
		expect(hops[1]).toHaveClass('blocking');
		expect(hops[1]).toHaveTextContent('collect.example');
		expect(hops[1]).toHaveTextContent('||collect.example^');
		expect(hops[1]).toHaveTextContent('adguard-dns-filter');
		expect(hops[1]).toHaveTextContent(m.querylog_verdict_blocked());
		expect(first.closest('.step')).toHaveTextContent(m.querylog_cname_none());
	});

	it('offers a Create rule button per hop that opens the sheet with that name and the opposite action', async () => {
		serve({
			'GET /api/v1/query-log/q1': () => ok(cnameRecord()),
			'GET /api/v1/filter-sets': sets(filterSet()),
		});
		const user = userEvent.setup();
		render(Page);

		const first = await screen.findByText('metrics.example.test', { selector: '.hop-name .value' });
		const hops = first.closest('.hops')!.querySelectorAll<HTMLElement>('.hop');
		await user.click(within(hops[1]).getByRole('button', { name: m.querylog_rule_create() }));

		const dialog = await screen.findByRole('dialog');
		expect(within(dialog).getByRole('textbox', { name: m.querylog_allow_domain() })).toHaveValue(
			'collect.example',
		);
		expect(
			within(dialog).getByRole('radio', { name: m.querylog_rule_action_allow() }),
		).toBeChecked();
	});

	it('hides the hop buttons from a viewer', async () => {
		setPrincipal({ role: 'viewer', actorId: 'bob', actorType: 'user', csrfToken: 'tok' });
		serve({ 'GET /api/v1/query-log/q1': () => ok(cnameRecord()) });
		render(Page);

		await screen.findByText('metrics.example.test', { selector: '.hop-name .value' });
		expect(
			screen.queryByRole('button', { name: m.querylog_rule_create() }),
		).not.toBeInTheDocument();
	});
});

describe('resolved answers', () => {
	it('lists each answer with its type, data and TTL', async () => {
		serve({
			'GET /api/v1/query-log/q1': () =>
				ok(
					record({
						filter: null,
						rcode: 'NOERROR',
						answer_source: 'resolver',
						answers: [
							{ type: 'CNAME', data: 'edge.cdn.example', ttl: 300 },
							{ type: 'A', data: '192.0.2.1', ttl: 60 },
						],
					}),
				),
		});
		render(Page);

		const title = await screen.findByRole('heading', { name: m.query_log_answers_title() });
		const section = title.closest('section');
		expect(section).not.toBeNull();
		const rows = section!.querySelectorAll('.answer');
		expect(rows).toHaveLength(2);
		expect(rows[0]).toHaveTextContent('CNAME');
		expect(rows[0]).toHaveTextContent('edge.cdn.example');
		expect(rows[0]).toHaveTextContent(m.query_log_answer_ttl({ ttl: '300' }));
		expect(rows[1]).toHaveTextContent('192.0.2.1');
		expect(rows[1]).toHaveTextContent(m.query_log_answer_ttl({ ttl: '60' }));
	});

	it('shows no answers section when the record has none', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => ok(record()) });
		render(Page);

		await screen.findByText('||ads.example.com^');
		expect(screen.queryByRole('heading', { name: m.query_log_answers_title() })).toBeNull();
	});
});

describe('burst lookup overview', () => {
	it('stays a single-record view without with params', async () => {
		serve({ 'GET /api/v1/query-log/q1': () => ok(record()) });
		render(Page);

		await screen.findByText('||ads.example.com^');
		expect(screen.queryByRole('heading', { name: m.querylog_section_lookup() })).toBeNull();
		expect(screen.queryByRole('listbox', { name: m.querylog_lookup_choose() })).toBeNull();
	});

	it('lists sibling query types and switches the detail view', async () => {
		pageState.search = '?with=q2&with=q3';
		serve({
			'GET /api/v1/query-log/q1': () =>
				ok(
					record({
						id: 'q1',
						query: { name: 'ads.example.com', type: 'A', class: 'IN' },
						answers: [],
					}),
				),
			'GET /api/v1/query-log/q2': () =>
				ok(
					record({
						id: 'q2',
						query: { name: 'ads.example.com', type: 'AAAA', class: 'IN' },
						rcode: 'NXDOMAIN',
						answers: [],
						timings: { select_us: 1000, filter_us: 2000, resolve_us: 0, total_us: 3000 },
					}),
				),
			'GET /api/v1/query-log/q3': () =>
				ok(
					record({
						id: 'q3',
						query: { name: 'ads.example.com', type: 'HTTPS', class: 'IN' },
						filter: null,
						rcode: 'NOERROR',
						answer_source: 'resolver',
						answers: [{ type: 'HTTPS', data: '1 . alpn="h2"', ttl: 300 }],
						timings: { select_us: 1000, filter_us: 1000, resolve_us: 5000, total_us: 7000 },
						steps: [
							{ stage: 'select', verdict: 'selected', selection: { cause: 'default' } },
							{ stage: 'resolve', verdict: 'resolved', source: 'recursion' },
						],
					}),
				),
		});
		const user = userEvent.setup();
		render(Page);

		expect(
			await screen.findByRole('heading', { name: m.querylog_section_lookup() }),
		).toBeInTheDocument();
		const chooser = screen.getByRole('listbox', { name: m.querylog_lookup_choose() });
		const options = within(chooser).getAllByRole('option');
		expect(options.map((option) => option.querySelector('.member-type')?.textContent)).toEqual([
			'A',
			'AAAA',
			'HTTPS',
		]);
		expect(options[0]).toHaveAttribute('aria-selected', 'true');
		expect(screen.getByText(m.querylog_stage_filter_qname())).toBeInTheDocument();

		await user.click(options[2]);
		expect(options[2]).toHaveAttribute('aria-selected', 'true');
		expect(await screen.findByText('1 . alpn="h2"')).toBeInTheDocument();
		const decision = screen
			.getByRole('heading', { name: m.querylog_section_decision() })
			.closest('section');
		expect(decision).not.toBeNull();
		expect(within(decision!).getByText(m.querylog_stage_resolve())).toBeInTheDocument();
		expect(within(decision!).queryByText(m.querylog_stage_filter_qname())).toBeNull();
	});
});
