// Subscription invariants for item 35, expressed against the real Worker in
// workerd with a stand-in for Listmonk.
//
// These encode the constraints established before any behaviour change:
//
//   * A KV record is not evidence of provider membership. Answering "already
//     subscribed" from KV alone tells a subscriber something the Worker has not
//     checked, and the inventory found a live case where the two disagree.
//   * A blocklisted address must never be reactivated by any path.
//   * A native Listmonk unsubscribe is intent. Re-creating the subscriber from an
//     older KV row would silently undo it.
//   * An address in KV with no upstream record must still be recoverable, or the
//     only retry channel for a failed background write disappears.
//
// The stand-in records every request, so "did not mutate" is asserted by
// inspecting what the Worker actually sent rather than by trusting a status code.

import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { TEST_BINDINGS, startRuntime } from './harness.mjs';


const LIST_URL = 'https://listmonk.runtime-suite.invalid';
const HMAC_SECRET = TEST_BINDINGS.UNSUBSCRIBE_HMAC_SECRET;
const LIST_ID = 3;

const PROVIDER_BINDINGS = {
  LISTMONK_API_URL: LIST_URL,
  LISTMONK_API_USER: 'runtime-suite',
  LISTMONK_API_TOKEN: 'runtime-suite-token',
  LISTMONK_LIST_ID: String(LIST_ID),
  LISTMONK_WELCOME_TEMPLATE_ID: '5',
};

// The one token the siteverify stand-in answers as issued by the site's widget.
const PASSING_TOKEN = 'runtime-suite-passing-token';
const CHALLENGE_HOSTNAME = 'site.runtime-suite.invalid';
const CHALLENGE_BINDINGS = {
  TURNSTILE_SECRET: 'runtime-suite-turnstile-secret',
  TURNSTILE_HOSTNAMES: CHALLENGE_HOSTNAME,
};
// Tokens siteverify accepts, but that were not issued for this form.
const FOREIGN_TOKENS = {
  'runtime-suite-other-action': { action: 'login', hostname: CHALLENGE_HOSTNAME },
  'runtime-suite-no-action': { hostname: CHALLENGE_HOSTNAME },
  'runtime-suite-other-hostname': { action: 'signup', hostname: 'elsewhere.runtime-suite.invalid' },
};

/**
 * Minimal Listmonk stand-in. Subscriber state is a map the test controls, so a
 * case can put the provider in any status without touching a real account.
 */
function emailFrom(bodyText) {
  try {
    const parsed = JSON.parse(bodyText ?? '{}');
    return typeof parsed.email === 'string' ? parsed.email.trim().toLowerCase() : null;
  } catch {
    return null;
  }
}

function createProviderStub() {
  const calls = [];
  const subscribers = new Map();
  // Final membership, so a test can assert the *end state* rather than merely
  // that some removal request was sent.
  const membership = new Map();
  const events = [];
  // Lets a case answer the lookup with a deliberately contradictory payload.
  let rawLookup = null;

  const json = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  const handler = async (request) => {
    const url = new URL(request.url);
    const method = request.method;
    let body = null;
    if (method !== 'GET' && method !== 'HEAD') {
      try {
        body = await request.clone().text();
      } catch {
        body = null;
      }
    }
    calls.push({ method, path: url.pathname, search: url.search, body });

    // Turnstile's siteverify shares the egress, so it is answered here too.
    if (url.hostname === 'challenges.cloudflare.com') {
      const token = JSON.parse(body ?? '{}').response;
      if (token === PASSING_TOKEN) return json({ success: true, action: 'signup', hostname: CHALLENGE_HOSTNAME, 'error-codes': [] });
      if (token in FOREIGN_TOKENS) return json({ success: true, ...FOREIGN_TOKENS[token], 'error-codes': [] });
      return json({ success: false, 'error-codes': ['invalid-input-response'] });
    }
    if (url.pathname === '/api/subscribers' && method === 'GET') {
      if (rawLookup) return rawLookup(request);
      const query = url.searchParams.get('query') ?? '';
      const match = /subscribers\.email\s*=\s*'([^']*)'/i.exec(query);
      const email = match?.[1]?.trim().toLowerCase();
      const record = email ? subscribers.get(email) : undefined;
      const results = record ? [record] : [];
      return json({ data: { results, total: results.length } });
    }
    if (url.pathname === '/api/subscribers' && method === 'POST') {
      // A create commits whatever the gate above decided to do.
      membership.set(emailFrom(body), true);
      events.push('create-commit');
      return json({ data: {} });
    }
    if (url.pathname === '/api/subscribers/query/lists' && method === 'PUT') {
      const parsed = body ? JSON.parse(body) : {};
      const target = /subscribers\.email = '([^']*)'/.exec(parsed.query ?? '')?.[1];
      if (target) membership.set(target.trim().toLowerCase(), false);
      events.push('remove-commit');
      return json({ data: {} });
    }
    if (url.pathname === '/api/tx') {
      events.push('welcome');
      return json({ data: {} });
    }
    return json({ data: {} });
  };

  return {
    calls,
    subscribers,
    handler,
    membership,
    events,
    setRawLookup: (fn) => { rawLookup = fn; },
    clearRawLookup: () => { rawLookup = null; },
    /** Requests that would create or re-enable a subscriber. */
    mutations: () => calls.filter((call) => call.method === 'POST' && call.path === '/api/subscribers'),
    reset: () => { calls.length = 0; },
  };
}

let harness;
let provider;
let ipCounter = 0;

function nextIP() {
  ipCounter += 1;
  return `198.51.100.${ipCounter}`;
}

async function drain() {
  return harness.drain();
}

function subscribe(email) {
  return harness.runtime.dispatchFetch('http://localhost/api/subscribe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': nextIP() },
    body: JSON.stringify({ email }),
  });
}

function tokenFor(email) {
  return `v1:${createHmac('sha256', HMAC_SECRET).update(email).digest('hex')}`;
}

function unsubscribe(email) {
  return harness.runtime.dispatchFetch('http://localhost/api/unsubscribe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': nextIP() },
    body: JSON.stringify({ email, token: tokenFor(email) }),
  });
}

/** Creates the KV record through the normal path, then clears the call log. */
async function seedSubscriber(email) {
  const first = await subscribe(email);
  assert.equal(first.status, 200);
  // Consume the body before draining, and never hand back an unread response.
  const body = await first.json();
  await drain();
  provider.reset();
  return body;
}

function setProviderStatus(email, { global = 'enabled', listStatus } = {}) {
  const lists = listStatus === undefined ? [] : [{ id: LIST_ID, subscription_status: listStatus }];
  provider.subscribers.set(email, { email, status: global, lists });
}

before(async () => {
  provider = createProviderStub();
  harness = await startRuntime({
    extraBindings: PROVIDER_BINDINGS,
    outboundService: provider.handler,
  });
});

after(async () => {
  if (harness) await harness.dispose();
});

describe('an existing KV record is not evidence of provider membership', () => {
  it('confirms an address that is genuinely subscribed', async () => {
    const email = 'invariant-confirmed@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { listStatus: 'confirmed' });

    const response = await subscribe(email);
    // Read the body before any further runtime request: the response is a live
    // stream and a drain request can invalidate it.
    const body = await response.json();
    await drain();

    assert.equal(body.message, 'Already subscribed');
    // A confirmed subscriber needs no create, so the recovery path stays quiet.
    assert.equal(provider.mutations().length, 0);
  });

  it('does not claim an unsubscribed address is subscribed, and does not re-create it', async () => {
    const email = 'invariant-unsubscribed@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { listStatus: 'unsubscribed' });

    const response = await subscribe(email);
    // Read the body before any further runtime request: the response is a live
    // stream and a drain request can invalidate it.
    const body = await response.json();
    await drain();

    // The inventory found a live instance of this: KV says present, Listmonk
    // says unsubscribed. Re-creating would undo a deliberate unsubscribe.
    assert.notEqual(body.message, 'Already subscribed');
    assert.notEqual(body.success, true);
    assert.equal(provider.mutations().length, 0, 'a native unsubscribe must not be overwritten');
  });

  it('never reactivates a blocklisted address', async () => {
    const email = 'invariant-blocklisted@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { global: 'blocklisted', listStatus: 'unsubscribed' });

    const response = await subscribe(email);
    // Read the body before any further runtime request: the response is a live
    // stream and a drain request can invalidate it.
    const body = await response.json();
    await drain();

    assert.notEqual(body.success, true);
    assert.equal(provider.mutations().length, 0, 'a blocklisted address must never be re-enabled');
  });

  it('still recovers an address that exists only in KV', async () => {
    const email = 'invariant-kv-only@example.com';
    await seedSubscriber(email);
    provider.subscribers.delete(email);

    await subscribe(email);
    await drain();

    // The two KV-only records from the inventory are exactly this shape. Without
    // this path a failed background write has no retry channel at all.
    assert.equal(provider.mutations().length, 1);
  });

  it('records the caller as subscribed_ip on the created subscriber', async () => {
    const email = 'invariant-client-ip@example.com';
    const clientIP = '198.51.100.77';

    const response = await harness.runtime.dispatchFetch('http://localhost/api/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': clientIP },
      body: JSON.stringify({ email }),
    });
    await response.json();
    await drain();

    // This is the only consent evidence Listmonk keeps, so it must name the
    // caller and not the object that relayed the request.
    const created = provider.mutations().find((call) => JSON.parse(call.body).email === email);
    assert.equal(JSON.parse(created.body).attribs.subscribed_ip, clientIP);
  });

  it('records the page the form was on as signup_page', async () => {
    const email = 'invariant-signup-page@example.com';
    const response = await harness.runtime.dispatchFetch('http://localhost/api/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.78' },
      body: JSON.stringify({ email, page: '/posts/variance-tax/' }),
    });
    await response.json();
    await drain();

    const created = provider.mutations().find((call) => JSON.parse(call.body).email === email);
    assert.equal(JSON.parse(created.body).attribs.signup_page, '/posts/variance-tax/');
  });

  let badPageCaller = 80;
  for (const [label, page] of [
    ['a full address', 'https://example.com/posts/x/'],
    ['a protocol-relative address', '//example.com/x'],
    ['markup', '/<script>'],
    ['a query', '/posts/x/?email=a@example.com'],
    ['a number', 7],
    ['a path over 200 characters', `/${'a'.repeat(200)}`],
  ]) {
    it(`accepts the signup and stores no signup_page for ${label}`, async () => {
      const email = `invariant-bad-page-${label.replace(/[^a-z]/g, '')}@example.com`;
      const response = await harness.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': `198.51.100.${badPageCaller++}` },
        body: JSON.stringify({ email, page }),
      });
      assert.equal(response.status, 200);
      await response.json();
      await drain();

      const created = provider.mutations().find((call) => JSON.parse(call.body).email === email);
      assert.ok(created);
      assert.equal('signup_page' in JSON.parse(created.body).attribs, false);
    });
  }
});

describe('the answer is only sent once provider state is known', () => {
  it('does not answer "already subscribed" from KV when the provider cannot be read', async () => {
    const email = 'invariant-unreadable@example.com';
    await seedSubscriber(email);

    // Make the lookup fail while the rest of the stub keeps working.
    const failing = async (request) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/subscribers' && request.method === 'GET') {
        provider.calls.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
        return new Response('{"error":"boom"}', { status: 500 });
      }
      return provider.handler(request);
    };

    const failingRuntime = await startRuntime({
      extraBindings: PROVIDER_BINDINGS,
      outboundService: failing,
    });
    try {
      // Seed the record in this runtime so the existing-record path is hit.
      const seeded = await failingRuntime.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.200' },
        body: JSON.stringify({ email }),
      });
      // The seed is an accepted intent; with an unreadable provider it settles at
      // 202 rather than claiming completion.
      assert.ok([200, 202].includes(seeded.status), `unexpected seed status ${seeded.status}`);
      // Consume the seed body before its drain, for the same reason as below.
      await seeded.json();
      await failingRuntime.drain();

      const response = await failingRuntime.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.201' },
        body: JSON.stringify({ email }),
      });
      // Read the body before any further runtime request: the response is a live
      // stream and a drain request can invalidate it.
      const body = await response.json();
      await failingRuntime.drain();

      // Unreadable is not confirmed: the subscriber must not be told they are on
      // the list, and a 5xx keeps the retry rather than being terminal.
      assert.notEqual(body.message, 'Already subscribed');
      assert.ok([200, 202].includes(response.status), `unexpected status ${response.status}`);
    } finally {
      await failingRuntime.dispose();
    }
  });
});

describe('a contradictory lookup response establishes nothing', () => {
  const cases = [
    ['a missing global status', { global: undefined, listStatus: 'confirmed' }],
    ['a disabled global status', { global: 'disabled', listStatus: 'confirmed' }],
    ['an unrecognised global status', { global: 'archived', listStatus: 'confirmed' }],
  ];

  for (const [name, shape] of cases) {
    it(`does not claim confirmation with ${name}`, async () => {
      const email = `invariant-status-${String(shape.global)}@example.com`;
      await seedSubscriber(email);
      provider.setRawLookup(() => new Response(JSON.stringify({
        data: {
          results: [{ email, status: shape.global, lists: [{ id: LIST_ID, subscription_status: shape.listStatus }] }],
          total: 1,
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } }));

      try {
        const response = await subscribe(email);
        const body = await response.json();
        await drain();
        assert.notEqual(body.message, 'Already subscribed');
        assert.equal(body.status, 'accepted');
        assert.equal(provider.mutations().length, 0);
      } finally {
        provider.clearRawLookup();
      }
    });
  }

  it('does not treat an empty result with a non-zero total as absence', async () => {
    const email = 'invariant-count-mismatch@example.com';
    await seedSubscriber(email);
    // The rows and the count disagree, so neither can be used to conclude that
    // the address is gone - and concluding that would issue a create.
    provider.setRawLookup(() => new Response(
      JSON.stringify({ data: { results: [], total: 1 } }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    ));

    try {
      const response = await subscribe(email);
      // Read the body before any further runtime request: the response is a live
      // stream and a drain request can invalidate it.
      const body = await response.json();
      await drain();
      assert.equal(body.status, 'accepted');
      assert.equal(provider.mutations().length, 0, 'a contradictory count must not trigger a create');
    } finally {
      provider.clearRawLookup();
    }
  });

  it('treats more than one match for an exact address as ambiguous', async () => {
    const email = 'invariant-multi-match@example.com';
    await seedSubscriber(email);
    // One matching row, but the count says there are two. Which one is the
    // subscriber is not something the response can answer.
    provider.setRawLookup(() => new Response(JSON.stringify({
      data: {
        results: [{ email, status: 'enabled', lists: [{ id: LIST_ID, subscription_status: 'confirmed' }] }],
        total: 2,
      },
    }), { status: 200, headers: { 'content-type': 'application/json' } }));

    try {
      const response = await subscribe(email);
      // Read the body before any further runtime request: the response is a live
      // stream and a drain request can invalidate it.
      const body = await response.json();
      await drain();
      assert.notEqual(body.message, 'Already subscribed');
      assert.equal(body.status, 'accepted');
    } finally {
      provider.clearRawLookup();
    }
  });

  for (const total of [-1, 0.5]) {
    it(`treats a ${total} count as uninterpretable rather than confirmed`, async () => {
      const email = `invariant-count-${String(total).replace('.', '_')}@example.com`;
      await seedSubscriber(email);
      // A matching, enabled, confirmed row with an impossible count. A `> 1`
      // bound would let these through to the length checks and report the
      // address as confirmed.
      provider.setRawLookup(() => new Response(JSON.stringify({
        data: {
          results: [{ email, status: 'enabled', lists: [{ id: LIST_ID, subscription_status: 'confirmed' }] }],
          total,
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } }));

      try {
        const response = await subscribe(email);
        const body = await response.json();
        await drain();
        assert.notEqual(body.message, 'Already subscribed');
        assert.equal(body.status, 'accepted');
        assert.equal(provider.mutations().length, 0);
      } finally {
        provider.clearRawLookup();
      }
    });
  }

  it('does not accept a result for a different address', async () => {
    const email = 'invariant-wrong-identity@example.com';
    await seedSubscriber(email);
    provider.setRawLookup(() => new Response(JSON.stringify({
      data: {
        results: [{ email: 'someone-else@example.com', status: 'enabled', lists: [{ id: LIST_ID, subscription_status: 'confirmed' }] }],
        total: 1,
      },
    }), { status: 200, headers: { 'content-type': 'application/json' } }));

    try {
      const response = await subscribe(email);
      // Read the body before any further runtime request: the response is a live
      // stream and a drain request can invalidate it.
      const body = await response.json();
      await drain();
      assert.notEqual(body.message, 'Already subscribed');
      assert.equal(body.status, 'accepted');
    } finally {
      provider.clearRawLookup();
    }
  });
});

describe('the browser can show the explanation', () => {
  it('returns an error string alongside the status for every non-confirmed state', async () => {
    const email = 'invariant-wording@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { listStatus: 'unsubscribed' });

    const response = await subscribe(email);
    // Read the body before any further runtime request: the response is a live
    // stream and a drain request can invalidate it.
    const body = await response.json();
    await drain();

    // site.js reads data.error on failure, so message alone is invisible.
    assert.equal(typeof body.error, 'string');
    assert.ok(body.error.length > 0);
    assert.equal(body.status, 'unsubscribed');
    assert.equal(body.message, body.error);
  });

  it('does not assert the subscription state when the provider is unreadable', async () => {
    const email = 'invariant-unreadable-wording@example.com';
    await seedSubscriber(email);
    provider.setRawLookup(() => new Response('{"error":"boom"}', { status: 500 }));

    try {
      const response = await subscribe(email);
      // Read the body before any further runtime request: the response is a live
      // stream and a drain request can invalidate it.
      const body = await response.json();
      await drain();
      // Accepted with a retry preserved; no claim about membership either way.
      assert.equal(body.status, 'accepted');
      const text = body.message ?? body.error ?? '';
      assert.doesNotMatch(text, /is not currently subscribed/i);
      assert.doesNotMatch(text, /already subscribed/i);
    } finally {
      provider.clearRawLookup();
    }
  });
});

describe('ordering is serialized per address', () => {
  async function coordinatorState(email) {
    const stub = await harness.coordinator(email);
    const response = await stub.fetch('https://coordinator/state');
    return response.json();
  }

  it('does not let a concurrent signup and unsubscribe both win', async () => {
    const email = 'invariant-race@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { listStatus: 'confirmed' });

    // Both are issued without awaiting the first. Before the coordinator these
    // could interleave and leave the stores disagreeing.
    const [first, second] = await Promise.all([subscribe(email), unsubscribe(email)]);
    await drain();

    // Either request may report accepted instead of completed, because one of
    // them is superseded by the other. What must hold is that neither claims a
    // conflicting final state and the provider sees at most one write.
    assert.ok([200, 202].includes(first.status), `unexpected subscribe status ${first.status}`);
    assert.ok([200, 202].includes(second.status), `unexpected unsubscribe status ${second.status}`);

    const state = await coordinatorState(email);
    const desired = state.intent.desired;
    // Whichever arrived last owns the outcome; the point is that exactly one
    // intent survives and the provider is converged to it.
    assert.ok(['subscribed', 'unsubscribed'].includes(desired));

    const writes = provider.calls.filter((c) => c.method !== 'GET');
    assert.ok(writes.length <= 1, `expected at most one provider write, saw ${JSON.stringify(writes)}`);
  });

  it('keeps the later unsubscribe when a signup is already recorded', async () => {
    const email = 'invariant-sub-then-unsub@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { listStatus: 'confirmed' });

    await unsubscribe(email);
    await drain();

    const state = await coordinatorState(email);
    assert.equal(state.intent.desired, 'unsubscribed');
    // The replacement intent is the tombstone: the KV shadow is gone but the
    // request to leave is still recorded.
    assert.ok(state.intent.seq >= 2);
  });

  it('does not resurrect an address after an unsubscribe', async () => {
    const email = 'invariant-no-resurrect@example.com';
    await seedSubscriber(email);
    setProviderStatus(email, { listStatus: 'unsubscribed' });

    await subscribe(email);
    await drain();
    const body = await (await subscribe(email)).json();

    // A fresh explicit signup is not silently turned into a re-subscription.
    assert.notEqual(body.message, 'Already subscribed');
    assert.equal(provider.mutations().length, 0);
  });
});

describe('failed provider work is durable', () => {
  it('accepts the intent, records a retry, and completes it later', async () => {
    const email = 'invariant-retry@example.com';
    // The address is absent upstream, so the coordinator will attempt a create —
    // and the provider refuses it.
    let failing = true;
    const store = createProviderStub();
    const base = store.handler;
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (failing && url.pathname === '/api/subscribers' && request.method === 'POST') {
        store.calls.push({ method: 'POST', path: url.pathname, search: url.search, body: null });
        return new Response('{"error":"boom"}', { status: 500 });
      }
      return base(request);
    };

    const retryHarness = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const response = await retryHarness.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.210' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await retryHarness.drain();

      assert.equal(response.status, 202);
      assert.equal(body.status, 'accepted');

      const stub = await retryHarness.coordinator(email);
      let state = await (await stub.fetch('https://coordinator/state')).json();
      assert.equal(state.intent.desired, 'subscribed');
      assert.equal(state.pending.attempts, 1);
      assert.ok(state.alarm, 'a retry alarm must be armed');

      // The provider recovers; the stored retry converges without a new request.
      failing = false;
      const syncResponse = await stub.fetch('https://coordinator/sync', { method: 'POST' });
      const synced = await syncResponse.json();
      assert.equal(synced.outcome, 'completed');

      state = await (await stub.fetch('https://coordinator/state')).json();
      assert.equal(state.pending, null);
      assert.ok(store.calls.some((c) => c.method === 'POST' && c.path === '/api/subscribers'));
    } finally {
      await retryHarness.dispose();
    }
  });
});

describe('provider effects are serialized per address', () => {
  it('leaves the provider unsubscribed when an unsubscribe arrives mid-create', async () => {
    const email = 'invariant-supersede@example.com';
    let releaseCreate;
    const createGate = new Promise((resolve) => { releaseCreate = resolve; });

    const store = createProviderStub();
    const base = store.handler;
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/subscribers' && request.method === 'POST') {
        store.calls.push({ method: 'POST', path: url.pathname, search: url.search, body: null });
        store.events.push('create-start');
        // Hold the create open so an unsubscribe arrives while it is in flight.
        await createGate;
      }
      return base(request);
    };

    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    const post = (path, body, ip) => local.runtime.dispatchFetch(`http://localhost${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
      body: JSON.stringify(body),
    });

    try {
      const signup = post('/api/subscribe', { email }, '198.51.100.220');
      await new Promise((resolve) => setTimeout(resolve, 50));
      const removal = post('/api/unsubscribe', { email, token: tokenFor(email) }, '198.51.100.221');
      await new Promise((resolve) => setTimeout(resolve, 50));
      releaseCreate();

      const signupBody = await (await signup).json();
      await (await removal).json();
      await local.drain();

      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();

      // The serialized claim: the intent is unsubscribed AND the provider agrees,
      // with no pending work left behind.
      assert.equal(state.intent.desired, 'unsubscribed');
      assert.equal(store.membership.get(email), false, 'provider must end unsubscribed');
      assert.equal(state.pending, null, 'no work may be left unscheduled');

      // Exactly one create and one remove, in that order. Compensation after the
      // fact would still leave the provider correct, so the sequence is what
      // distinguishes serialization from repair.
      const commits = store.events.filter((e) => e === 'create-commit' || e === 'remove-commit');
      assert.deepEqual(commits, ['create-commit', 'remove-commit'], `unexpected order ${commits.join(' > ')}`);
      assert.equal(store.events.filter((e) => e === 'create-start').length, 1, 'the create must not be retried');
      // The signup's answer must match what actually happened for it.
      assert.ok(signupBody.status === 'accepted' || signupBody.message === 'Subscribed successfully');
    } finally {
      await local.dispose();
    }
  });
});

describe('welcome mail is sent once per intent', () => {
  it('does not resend the welcome when the same intent is synced again', async () => {
    const email = 'invariant-welcome-once@example.com';
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.230' },
        body: JSON.stringify({ email }),
      });
      assert.equal(response.status, 200);
      await response.json();
      await local.drain();

      const welcomes = () => store.calls.filter((c) => c.method === 'POST' && c.path === '/api/tx').length;
      assert.equal(welcomes(), 1, 'the create should send exactly one welcome');

      // A second convergence of the same intent must not send another.
      const stub = await local.coordinator(email);
      await stub.fetch('https://coordinator/sync', { method: 'POST' });
      await stub.fetch('https://coordinator/sync', { method: 'POST' });

      assert.equal(welcomes(), 1, 'a re-sync must not duplicate the welcome');
    } finally {
      await local.dispose();
    }
  });
});

describe('durable state is recoverable', () => {
  it('records a recoverable operation when the KV shadow write fails', async () => {
    const email = 'invariant-kv-failure@example.com';
    const store = createProviderStub();
    // No KV binding at all: the rate limiter fails open, so the request reaches
    // the coordinator and its shadow write is what fails.
    const local = await startRuntime({
      extraBindings: PROVIDER_BINDINGS,
      outboundService: store.handler,
      withKv: false,
    });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.240' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();

      assert.equal(response.status, 202);
      assert.equal(body.status, 'accepted');

      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();

      // Intent survives the failed write, and work is scheduled to finish it.
      assert.equal(state.intent.desired, 'subscribed');
      assert.ok(state.pending, 'a failed KV write must leave a recoverable operation');
      assert.equal(state.pending.kind, 'shadow');
      assert.ok(state.alarm, 'the recovery must be scheduled, not merely recorded');
      assert.equal(store.membership.get(email), undefined, 'the provider must not be touched yet');
    } finally {
      await local.dispose();
    }
  });

  describe('a create the provider answers with an error', () => {
    function rejecting(answer) {
      const store = createProviderStub();
      const base = store.handler;
      return {
        store,
        handler: async (request) => {
          const response = await base(request);
          return request.method === 'POST' && new URL(request.url).pathname === '/api/subscribers' ? answer() : response;
        },
      };
    }
    async function attempt(email, answer, ip) {
      const { store, handler } = rejecting(answer);
      const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: handler });
      try {
        const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
          body: JSON.stringify({ email }),
        });
        const body = await response.json();
        await local.drain();
        const stub = await local.coordinator(email);
        const state = await (await stub.fetch('https://coordinator/state')).json();
        return { response, body, state, store };
      } finally {
        await local.dispose();
      }
    }

    for (const status of [400, 403, 422]) {
      it(`treats HTTP ${status} as terminal`, async () => {
        const { response, body, state, store } = await attempt(
          `invariant-create-${status}@example.com`,
          () => new Response('{"message":"invalid"}', { status }),
          '198.51.100.241',
        );
        assert.equal(response.status, 503);
        assert.equal(body.success, false);
        assert.equal(state.pending, null, 'a permanent rejection must not retry');
        assert.equal(state.alarm, null);
        assert.equal(state.exhausted, null, 'a refusal is not exhausted work');
        assert.equal(store.calls.filter((call) => call.path === '/api/tx').length, 0);
      });
    }

    for (const [name, answer] of [
      ['HTTP 429', () => new Response('slow down', { status: 429 })],
      ['HTTP 500', () => new Response('boom', { status: 500 })],
      ['HTTP 503', () => new Response('down', { status: 503 })],
      ['a network failure', () => { throw new Error('connection reset'); }],
    ]) {
      it(`keeps ${name} retryable`, async () => {
        const { response, body, state } = await attempt('invariant-create-transient@example.com', answer, '198.51.100.242');
        assert.equal(response.status, 202);
        assert.equal(body.status, 'accepted');
        assert.equal(state.pending.attempts, 1);
        assert.ok(state.alarm);
      });
    }

    it('still treats HTTP 409 as an existing subscriber', async () => {
      const { response, state } = await attempt(
        'invariant-create-409@example.com',
        () => new Response('{"message":"exists"}', { status: 409 }),
        '198.51.100.243',
      );
      assert.equal(response.status, 200);
      assert.equal(state.pending, null);
    });
  });

  it('answers unverified and stops when the subscriber has no row for this list', async () => {
    const email = 'invariant-no-list-row@example.com';
    const store = createProviderStub();
    store.subscribers.set(email, { email, status: 'enabled', lists: [{ id: LIST_ID + 1, subscription_status: 'confirmed' }] });
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.244' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();

      assert.equal(response.status, 200);
      assert.equal(body.success, false);
      assert.equal(body.status, 'unverified');
      assert.equal(body.message, "We couldn't verify your subscription. Please try again later or contact us.");
      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();
      assert.equal(state.pending, null);
      assert.equal(state.alarm, null);
      assert.equal(state.exhausted, null);
      assert.equal(store.mutations().length, 0);
    } finally {
      await local.dispose();
    }
  });

  it('keeps the retry budget when the lookup fails transiently', async () => {
    const email = 'invariant-lookup-retry@example.com';
    const store = createProviderStub();
    const base = store.handler;
    let phase = 'create-fails';
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/subscribers' && request.method === 'POST' && phase === 'create-fails') {
        store.calls.push({ method: 'POST', path: url.pathname, search: url.search, body: null });
        return new Response('{"error":"boom"}', { status: 500 });
      }
      if (url.pathname === '/api/subscribers' && request.method === 'GET' && phase === 'lookup-fails') {
        store.calls.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
        return new Response('{"error":"unavailable"}', { status: 503 });
      }
      return base(request);
    };

    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const signup = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.241' },
        body: JSON.stringify({ email }),
      });
      await signup.json();
      await local.drain();

      const stub = await local.coordinator(email);
      let state = await (await stub.fetch('https://coordinator/state')).json();
      assert.equal(state.pending.attempts, 1);

      // The next attempt fails in the lookup instead of the create.
      phase = 'lookup-fails';
      const sync = await (await stub.fetch('https://coordinator/sync', { method: 'POST' })).json();
      assert.equal(sync.outcome, 'pending');

      state = await (await stub.fetch('https://coordinator/state')).json();
      // A transient lookup failure must not discard accepted work.
      assert.ok(state.pending, 'the pending operation must survive a 503 lookup');
      assert.equal(state.pending.attempts, 2);
      assert.ok(state.alarm, 'a retry must remain scheduled');
      assert.equal(store.membership.get(email), undefined, 'no create may happen on an unreadable lookup');
    } finally {
      await local.dispose();
    }
  });
});

describe('the provider phase is bounded as a whole', () => {
  it('gives up on a slow sequence inside the budget, not at the 30-second reset', async () => {
    const email = 'invariant-stall@example.com';
    const store = createProviderStub();
    const base = store.handler;
    const slow = () => new Promise((resolve) => setTimeout(resolve, 6000));
    store.handler = async (request) => {
      const url = new URL(request.url);
      // Each call is inside its own 10-second timer, so only a combined budget
      // bounds the sequence: lookup, create and welcome together.
      if (url.pathname === '/api/subscribers' || url.pathname === '/api/tx') await slow();
      return base(request);
    };

    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, PROVIDER_BUDGET_MS: '2000' },
      outboundService: store.handler,
    });
    try {
      const started = Date.now();
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.251' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();
      const elapsed = Date.now() - started;

      assert.ok(elapsed < 8000, `took ${elapsed}ms, which means the sequence outlived the budget`);
      assert.equal(body.status, 'accepted');

      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();
      // The boundary the reset made observable: durable state survives and agrees.
      assert.equal(state.intent.desired, 'subscribed');
      assert.ok(state.pending, 'an over-budget sequence must leave recoverable work');
      assert.ok(state.alarm, 'the recovery must remain scheduled');
    } finally {
      await local.dispose();
    }
  });

  it('bounds a provider body that never finishes', async () => {
    const email = 'invariant-stall-body@example.com';
    const store = createProviderStub();
    const base = store.handler;
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/subscribers' && request.method === 'GET') {
        // Headers arrive, the body never completes. This is the read the lookup
        // actually performs, unlike the create path which never reads a 200 body.
        return new Response(new ReadableStream({ start() {} }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return base(request);
    };

    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, PROVIDER_BUDGET_MS: '1500' },
      outboundService: store.handler,
    });
    try {
      const started = Date.now();
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.252' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();
      const elapsed = Date.now() - started;

      // The budget, not the 10-second per-call timer, has to bound this.
      assert.ok(elapsed < 6000, `took ${elapsed}ms`);
      assert.equal(body.status, 'accepted');
      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();
      assert.ok(state.pending);
      assert.ok(state.alarm);
    } finally {
      await local.dispose();
    }
  });
});

describe('an unfinished shadow write does not discard work', () => {
  it('runs an unsubscribe retry even though the old KV record is still present', async () => {
    const email = 'invariant-shadow-retry@example.com';
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      // An active subscriber: KV record present, provider active.
      const seeded = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.260' },
        body: JSON.stringify({ email }),
      });
      await seeded.json();
      await local.drain();
      assert.equal(store.membership.get(email), true);

      const stub = await local.coordinator(email);
      // Emulate intent recorded while the shadow delete has not happened yet: the
      // precise state left by a transient KV failure.
      await stub.fetch('https://coordinator/intent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ desired: 'unsubscribed', email }),
      });

      const sync = await (await stub.fetch('https://coordinator/sync', { method: 'POST' })).json();

      // The retry must complete, not treat its own unfinished shadow write as a
      // newer intent.
      assert.equal(sync.outcome, 'completed');
      assert.equal(store.membership.get(email), false, 'the removal must actually run');
    } finally {
      await local.dispose();
    }
  });
});

describe('the provider phase is bounded as a whole', () => {
  it('gives up on a slow sequence inside the budget, not at the 30-second reset', async () => {
    const email = 'invariant-stall@example.com';
    const store = createProviderStub();
    const base = store.handler;
    const slow = () => new Promise((resolve) => setTimeout(resolve, 6000));
    store.handler = async (request) => {
      const url = new URL(request.url);
      // Each call is inside its own 10-second timer, so only a combined budget
      // bounds the sequence: lookup, create and welcome together.
      if (url.pathname === '/api/subscribers' || url.pathname === '/api/tx') await slow();
      return base(request);
    };

    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, PROVIDER_BUDGET_MS: '2000' },
      outboundService: store.handler,
    });
    try {
      const started = Date.now();
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.251' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();
      const elapsed = Date.now() - started;

      assert.ok(elapsed < 8000, `took ${elapsed}ms, which means the sequence outlived the budget`);
      assert.equal(body.status, 'accepted');

      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();
      // The boundary the reset made observable: durable state survives and agrees.
      assert.equal(state.intent.desired, 'subscribed');
      assert.ok(state.pending, 'an over-budget sequence must leave recoverable work');
      assert.ok(state.alarm, 'the recovery must remain scheduled');
    } finally {
      await local.dispose();
    }
  });

  it('bounds a provider body that never finishes', async () => {
    const email = 'invariant-stall-body@example.com';
    const store = createProviderStub();
    const base = store.handler;
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/subscribers' && request.method === 'GET') {
        // Headers arrive, the body never completes. This is the read the lookup
        // actually performs, unlike the create path which never reads a 200 body.
        return new Response(new ReadableStream({ start() {} }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return base(request);
    };

    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, PROVIDER_BUDGET_MS: '1500' },
      outboundService: store.handler,
    });
    try {
      const started = Date.now();
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.252' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();
      const elapsed = Date.now() - started;

      // The budget, not the 10-second per-call timer, has to bound this.
      assert.ok(elapsed < 6000, `took ${elapsed}ms`);
      assert.equal(body.status, 'accepted');
      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();
      assert.ok(state.pending);
      assert.ok(state.alarm);
    } finally {
      await local.dispose();
    }
  });
});

describe('the deadline reaches welcome and fallback', () => {
  it('bounds a slow welcome, not just lookup and create', async () => {
    const email = 'invariant-slow-welcome@example.com';
    const store = createProviderStub();
    const base = store.handler;
    store.handler = async (request) => {
      const url = new URL(request.url);
      // Lookup and create are fast, so the budget is only consumed by the welcome.
      if (url.pathname === '/api/tx') {
        await new Promise((resolve) => setTimeout(resolve, 6000));
      }
      return base(request);
    };

    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, PROVIDER_BUDGET_MS: '1500' },
      outboundService: store.handler,
    });
    try {
      const started = Date.now();
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.270' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();
      const elapsed = Date.now() - started;

      // Previously ~3.5 s because the welcome ignored the caller's deadline.
      assert.ok(elapsed < 3000, `took ${elapsed}ms, so the welcome ignored the budget`);
      // The subscription itself completed; what was cut short is the welcome.
      assert.ok([200, 202].includes(response.status), `unexpected status ${response.status}`);
      assert.equal(body.success, true);
    } finally {
      await local.dispose();
    }
  });

  it('bounds a slow Plunk fallback when the welcome fails', async () => {
    const email = 'invariant-slow-fallback@example.com';
    const store = createProviderStub();
    const base = store.handler;
    let plunkCalls = 0;
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (url.pathname === '/api/tx') return new Response('{"error":"boom"}', { status: 500 });
      if (url.host === 'next-api.useplunk.com') {
        plunkCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 6000));
        return new Response('{}', { status: 200 });
      }
      return base(request);
    };

    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, PLUNK_SECRET_KEY: 'runtime-suite-plunk', PROVIDER_BUDGET_MS: '1500' },
      outboundService: store.handler,
    });
    try {
      const started = Date.now();
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.271' },
        body: JSON.stringify({ email }),
      });
      const body = await response.json();
      await local.drain();
      const elapsed = Date.now() - started;

      assert.ok(elapsed < 3500, `took ${elapsed}ms, so the fallback ignored the budget`);
      assert.ok([200, 202].includes(response.status), `unexpected status ${response.status}`);
      assert.equal(body.success, true);
      // A missing fallback would also finish quickly, so assert it was attempted.
      assert.ok(plunkCalls > 0, 'the Plunk fallback must actually be attempted');
    } finally {
      await local.dispose();
    }
  });
});

describe('the KV shadow is actually maintained', () => {
  it('writes the record on subscribe and removes it on unsubscribe', async () => {
    const email = 'invariant-shadow@example.com';
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const signup = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.282' },
        body: JSON.stringify({ email }),
      });
      await signup.json();
      await local.drain();
      assert.ok(await local.kv.get(email), 'subscribe must write the KV shadow');

      const removal = await local.runtime.dispatchFetch('http://localhost/api/unsubscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.283' },
        body: JSON.stringify({ email, token: tokenFor(email) }),
      });
      await removal.json();
      await local.drain();
      assert.equal(await local.kv.get(email), null, 'unsubscribe must remove the KV shadow');
      assert.equal(store.membership.get(email), false);
    } finally {
      await local.dispose();
    }
  });
});

describe('an anonymous signup cannot cancel an accepted removal', () => {
  it('keeps the pending removal and reports the address as unsubscribed', async () => {
    const email = 'invariant-cancel-removal@example.com';
    const store = createProviderStub();
    const base = store.handler;
    let removeFails = true;
    store.handler = async (request) => {
      const url = new URL(request.url);
      if (removeFails && url.pathname === '/api/subscribers/query/lists' && request.method === 'PUT') {
        store.calls.push({ method: 'PUT', path: url.pathname, search: url.search, body: null });
        return new Response('{"error":"boom"}', { status: 500 });
      }
      return base(request);
    };

    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const signup = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.284' },
        body: JSON.stringify({ email }),
      });
      await signup.json();
      await local.drain();

      // An authenticated unsubscribe is accepted but cannot complete yet.
      const removal = await local.runtime.dispatchFetch('http://localhost/api/unsubscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.285' },
        body: JSON.stringify({ email, token: tokenFor(email) }),
      });
      const removalBody = await removal.json();
      await local.drain();
      assert.equal(removal.status, 202);
      assert.equal(removalBody.status, 'accepted');

      // Anyone who knows the address tries to sign it up again.
      const stranger = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.286' },
        body: JSON.stringify({ email }),
      });
      const strangerBody = await stranger.json();
      await local.drain();

      const stub = await local.coordinator(email);
      const state = await (await stub.fetch('https://coordinator/state')).json();

      assert.notEqual(strangerBody.message, 'Subscribed successfully');
      assert.equal(state.intent.desired, 'unsubscribed', 'the accepted removal must survive');
      assert.ok(state.pending, 'its retry must still be scheduled');
      assert.equal(state.pending.kind, 'remove');
    } finally {
      await local.dispose();
    }
  });
});

describe('an unresolved removal is protected whatever it is waiting on', () => {
  it('refuses an anonymous signup while a shadow repair is pending', async () => {
    const email = 'invariant-shadow-pending@example.com';
    const store = createProviderStub();
    // No KV binding at all, so the shadow step fails and the queued operation is
    // a shadow repair rather than a removal.
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler, withKv: false });
    try {
      const stub = await local.coordinator(email);
      await stub.fetch('https://coordinator/intent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ desired: 'unsubscribed', email }),
      });

      let state = await (await stub.fetch('https://coordinator/state')).json();
      assert.equal(state.pending.kind, 'shadow', 'this case must exercise the shadow kind');

      const signup = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.300' },
        body: JSON.stringify({ email }),
      });
      const body = await signup.json();
      await local.drain();

      assert.notEqual(body.message, 'Subscribed successfully');
      assert.notEqual(body.message, 'Already subscribed');
      state = await (await stub.fetch('https://coordinator/state')).json();
      assert.equal(state.intent.desired, 'unsubscribed', 'the removal intent must survive');
      assert.ok(state.pending, 'its retry must survive too');
    } finally {
      await local.dispose();
    }
  });
});

describe('a removal never deletes the shadow before it can act', () => {
  it('keeps the KV record when the provider is unconfigured', async () => {
    const email = 'invariant-unconfigured-removal@example.com';
    // No Listmonk configuration at all.
    const local = await startRuntime({ outboundService: async () => new Response('{}', { status: 200 }) });
    try {
      await local.kv.put(email, { timestamp: '2026-01-01T00:00:00.000Z', ip: 'x', userAgent: 'x', seq: 1 });
      assert.ok(await local.kv.get(email));

      const removal = await local.runtime.dispatchFetch('http://localhost/api/unsubscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.302' },
        body: JSON.stringify({ email, token: tokenFor(email) }),
      });
      const body = await removal.json();
      await local.drain();

      assert.equal(removal.status, 502);
      assert.equal(body.success, false);
      // Deleting it first would leave KV empty while Listmonk keeps mailing.
      assert.ok(await local.kv.get(email), 'the shadow must not be removed when the provider cannot act');
    } finally {
      await local.dispose();
    }
  });
});

describe('double opt-in', () => {
  const OPTIN_BINDINGS = { ...PROVIDER_BINDINGS, DOUBLE_OPTIN: 'on' };

  function post(local, email, ip, fields = {}) {
    return local.runtime.dispatchFetch('http://localhost/api/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
      body: JSON.stringify({ email, ...fields }),
    });
  }
  // Enforcement stays off here, so a token decides only whether a signup is verified.
  const VERIFYING_BINDINGS = { ...OPTIN_BINDINGS, ...CHALLENGE_BINDINGS };
  const PASSED = { 'cf-turnstile-response': PASSING_TOKEN };

  it('leaves the confirmation to Listmonk and sends no welcome', async () => {
    const email = 'invariant-optin@example.com';
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: OPTIN_BINDINGS, outboundService: store.handler });
    try {
      const response = await post(local, email, '198.51.100.80');
      const body = await response.json();
      await local.drain();

      assert.equal(body.success, true);
      assert.equal(body.status, 'confirmation_required');
      assert.equal(JSON.parse(store.mutations()[0].body).preconfirm_subscriptions, false);
      assert.equal(store.calls.filter((call) => call.path === '/api/tx').length, 0);
    } finally {
      await local.dispose();
    }
  });

  it('does not recreate or report a failure for an unclicked link', async () => {
    const email = 'invariant-optin-pending@example.com';
    const store = createProviderStub();
    store.subscribers.set(email, { email, status: 'enabled', lists: [{ id: LIST_ID, subscription_status: 'unconfirmed' }] });
    const local = await startRuntime({ extraBindings: OPTIN_BINDINGS, outboundService: store.handler });
    try {
      const response = await post(local, email, '198.51.100.81');
      const body = await response.json();
      await local.drain();

      assert.equal(body.status, 'confirmation_required');
      assert.equal(store.mutations().length, 0);
    } finally {
      await local.dispose();
    }
  });

  describe('resending the opt-in for an unclicked link', () => {
    const HOUR = 3_600_000;
    const unconfirmed = (email, id = 4242) => ({ id, email, status: 'enabled', lists: [{ id: LIST_ID, subscription_status: 'unconfirmed' }] });
    const resends = (store) => store.calls.filter((call) => /^\/api\/subscribers\/[^/]+\/optin$/.test(call.path));
    const state = async (stub) => (await stub.fetch('https://coordinator/state')).json();

    it('resends once through the subscriber id from the lookup, and never recreates', async () => {
      const email = 'invariant-resend@example.com';
      const store = createProviderStub();
      store.subscribers.set(email, unconfirmed(email));
      const local = await startRuntime({ extraBindings: VERIFYING_BINDINGS, outboundService: store.handler });
      try {
        const bodies = [];
        for (const ip of ['198.51.100.82', '198.51.100.83', '198.51.100.84']) {
          bodies.push(await (await post(local, email, ip, PASSED)).json());
        }
        await local.drain();

        for (const body of bodies) assert.equal(body.status, 'confirmation_required');
        assert.deepEqual(resends(store).map((call) => [call.method, call.path]), [['POST', '/api/subscribers/4242/optin']]);
        assert.equal(store.mutations().length, 0, 'a pending address is never recreated');
      } finally {
        await local.dispose();
      }
    });

    for (const [name, fields] of [['no token', {}], ['a token that fails', { 'cf-turnstile-response': 'forged' }]]) {
      it(`does not resend for a caller with ${name}, however old the last mail is`, async () => {
        const email = `invariant-resend-unverified-${Object.keys(fields).length}@example.com`;
        const store = createProviderStub();
        store.subscribers.set(email, unconfirmed(email));
        const local = await startRuntime({ scheduler: true, extraBindings: VERIFYING_BINDINGS, outboundService: store.handler });
        try {
          const stub = await local.coordinator(email);
          await stub.fetch('https://coordinator/fixture', {
            method: 'POST',
            body: JSON.stringify({ seed: { 'optin-resent-at': Date.now() - 25 * HOUR } }),
          });
          for (const ip of ['198.51.100.94', '198.51.100.95']) {
            const body = await (await post(local, email, ip, fields)).json();
            // The answer is the same as for a reader, so it reveals nothing.
            assert.equal(body.status, 'confirmation_required');
          }
          await local.drain();

          assert.equal(resends(store).length, 0);
          assert.equal(store.mutations().length, 0);
        } finally {
          await local.dispose();
        }
      });
    }

    describe('the 48-hour reminder', () => {
      const intent = (email, desired = 'subscribed') => ({ email, desired, seq: 1, updatedAt: new Date().toISOString() });
      const seedState = (stub, seed) => stub.fetch('https://coordinator/fixture', { method: 'POST', body: JSON.stringify({ seed }) });
      const settled = async (stub) => {
        for (let i = 0; i < 200; i++) {
          const current = await state(stub);
          const metrics = await (await stub.fetch('https://coordinator/metrics')).json();
          const waiting = metrics.delays.at(-1) > 1000;
          if (current.pending === null && (current.reminder === null || waiting)) return { ...current, requested: metrics.delays.at(-1) };
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        assert.fail(`the reminder did not settle: ${JSON.stringify(await state(stub))}`);
      };
      async function withReminder(email, seed, check, { subscriber = unconfirmed(email), wrap } = {}) {
        const store = createProviderStub();
        if (subscriber) store.subscribers.set(email, subscriber);
        const base = store.handler;
        const local = await startRuntime({
          scheduler: true,
          extraBindings: OPTIN_BINDINGS,
          outboundService: wrap ? wrap(base) : base,
        });
        try {
          const stub = await local.coordinator(email);
          await seedState(stub, seed);
          await check(stub, store);
        } finally {
          await local.dispose();
        }
      }

      it('waits 48 hours after a first signup that passed the challenge', async () => {
        const email = 'invariant-reminder-armed@example.com';
        const store = createProviderStub();
        const local = await startRuntime({ scheduler: true, extraBindings: VERIFYING_BINDINGS, outboundService: store.handler });
        try {
          const before = Date.now();
          const body = await (await post(local, email, '198.51.100.90', PASSED)).json();
          await local.drain();

          assert.equal(body.status, 'confirmation_required');
          const stored = await settled(await local.coordinator(email));
          assert.ok(Math.abs(stored.reminder - before - 48 * HOUR) < 60_000, 'the reminder is due in 48 hours');
          assert.ok(Math.abs(stored.requested - 48 * HOUR) < 60_000, 'the end of the signup must leave the reminder armed');
          assert.equal(resends(store).length, 0);
        } finally {
          await local.dispose();
        }
      });

      for (const [name, fields] of [['no token', {}], ['a token that fails', { 'cf-turnstile-response': 'forged' }]]) {
        it(`arms no reminder and no alarm for a first signup with ${name}`, async () => {
          const email = `invariant-reminder-unverified-${Object.keys(fields).length}@example.com`;
          const store = createProviderStub();
          const local = await startRuntime({ scheduler: true, extraBindings: VERIFYING_BINDINGS, outboundService: store.handler });
          try {
            const body = await (await post(local, email, '198.51.100.92', fields)).json();
            await local.drain();

            // The signup itself is unchanged: Listmonk mails the opt-in link once.
            assert.equal(body.status, 'confirmation_required');
            assert.equal(store.mutations().length, 1);
            const stub = await local.coordinator(email);
            const stored = await settled(stub);
            assert.equal(stored.reminder, null);
            assert.equal(stored.alarm, null, 'nothing is left that could wake up and mail');
            assert.equal(resends(store).length, 0);
          } finally {
            await local.dispose();
          }
        });
      }

      it('drops an armed reminder when an unverified signup recreates the address', async () => {
        const email = 'invariant-reminder-recreated@example.com';
        // The provider no longer has the address, so the signup creates it again.
        await withReminder(email, { intent: intent(email), 'optin-reminder-at': Date.now() + 47 * HOUR }, async (stub, store) => {
          const signup = await stub.fetch('https://coordinator/intent', {
            method: 'POST',
            body: JSON.stringify({ desired: 'subscribed', email, ip: '198.51.100.93', verified: false }),
          });
          assert.equal((await signup.json()).awaitingConfirmation, true);

          const stored = await state(stub);
          assert.equal(store.mutations().length, 1);
          assert.equal(stored.reminder, null);
          assert.equal(stored.alarm, null);
        }, { subscriber: null });
      });

      it('mails an unclicked link once, and does not arm again', async () => {
        const email = 'invariant-reminder-due@example.com';
        await withReminder(email, { intent: intent(email), 'optin-reminder-at': Date.now() - 1000 }, async (stub, store) => {
          const stored = await settled(stub);
          assert.deepEqual(resends(store).map((call) => call.path), ['/api/subscribers/4242/optin']);
          assert.equal(stored.reminder, null);
          assert.equal(stored.alarm, null);
          assert.equal(store.mutations().length, 0);
        });
      });

      for (const [name, status] of [['confirmed', 'confirmed'], ['unsubscribed', 'unsubscribed']]) {
        it(`sends nothing to a ${name} reader`, async () => {
          const email = `invariant-reminder-${name}@example.com`;
          const subscriber = { ...unconfirmed(email), lists: [{ id: LIST_ID, subscription_status: status }] };
          await withReminder(email, { intent: intent(email), 'optin-reminder-at': Date.now() - 1000 }, async (stub, store) => {
            const stored = await settled(stub);
            assert.equal(resends(store).length, 0);
            assert.equal(stored.reminder, null);
          }, { subscriber });
        });
      }

      it('sends nothing after the reader asked to leave', async () => {
        const email = 'invariant-reminder-left@example.com';
        await withReminder(email, { intent: intent(email, 'unsubscribed'), 'optin-reminder-at': Date.now() - 1000 }, async (stub, store) => {
          const stored = await settled(stub);
          assert.equal(resends(store).length, 0);
          assert.equal(stored.reminder, null);
        });
      });

      it('counts as a resend, so one sent recently stops it', async () => {
        const email = 'invariant-reminder-recent@example.com';
        const seed = { intent: intent(email), 'optin-reminder-at': Date.now() - 1000, 'optin-resent-at': Date.now() - HOUR };
        await withReminder(email, seed, async (stub, store) => {
          const stored = await settled(stub);
          assert.equal(resends(store).length, 0);
          assert.equal(stored.reminder, null);
        });
      });

      const lookupFails = (base) => async (request) => (
        new URL(request.url).pathname === '/api/subscribers' ? new Response('{}', { status: 503 }) : base(request)
      );

      it('keeps the reminder through a Listmonk outage', async () => {
        const email = 'invariant-reminder-outage@example.com';
        await withReminder(email, { intent: intent(email), 'optin-reminder-at': Date.now() - 1000 }, async (stub, store) => {
          const stored = await settled(stub);
          assert.equal(resends(store).length, 0);
          assert.ok(stored.reminder, 'an unanswered lookup must keep the reminder');
          assert.ok(Math.abs(stored.requested - HOUR) < 60_000, 'the next attempt is in one hour');
        }, { wrap: lookupFails });
      });

      it('drops the reminder when the outage outlasts the limit', async () => {
        const email = 'invariant-reminder-stale@example.com';
        await withReminder(email, { intent: intent(email), 'optin-reminder-at': Date.now() - 25 * HOUR }, async (stub, store) => {
          const stored = await settled(stub);
          assert.equal(resends(store).length, 0);
          assert.equal(stored.reminder, null);
          assert.equal(stored.alarm, null);
        }, { wrap: lookupFails });
      });

      it('survives retry work that ends first', async () => {
        const email = 'invariant-reminder-retry@example.com';
        const due = Date.now() + 40 * HOUR;
        const pending = { kind: 'create', seq: 1, attempts: 1, lastError: 'x', nextAt: Date.now() };
        await withReminder(email, { intent: intent(email), pending, 'optin-reminder-at': due }, async (stub) => {
          const stored = await settled(stub);
          assert.equal(stored.reminder, due);
          assert.ok(Math.abs(stored.requested - 40 * HOUR) < 60_000, 'finished retries must not cancel the reminder');
        });
      });
    });

    for (const [age, expected] of [[23, 0], [25, 1]]) {
      it(`${expected ? 'resends' : 'holds back'} when the last resend was ${age} hours ago`, async () => {
        const email = `invariant-resend-${age}h@example.com`;
        const store = createProviderStub();
        store.subscribers.set(email, unconfirmed(email));
        const local = await startRuntime({ scheduler: true, extraBindings: VERIFYING_BINDINGS, outboundService: store.handler });
        try {
          const stub = await local.coordinator(email);
          await stub.fetch('https://coordinator/fixture', {
            method: 'POST',
            body: JSON.stringify({ seed: { 'optin-resent-at': Date.now() - age * HOUR } }),
          });
          const body = await (await post(local, email, '198.51.100.85', PASSED)).json();
          await local.drain();

          assert.equal(body.status, 'confirmation_required');
          assert.equal(resends(store).length, expected);
        } finally {
          await local.dispose();
        }
      });
    }

    for (const [name, fail] of [
      ['an HTTP failure', () => new Response('{"message":"error"}', { status: 500 })],
      ['a network failure', () => { throw new Error('connection reset'); }],
    ]) {
      it(`keeps the response and the retry budget after ${name}`, async () => {
        const email = 'invariant-resend-failed@example.com';
        const store = createProviderStub();
        store.subscribers.set(email, unconfirmed(email));
        const base = store.handler;
        const local = await startRuntime({
          extraBindings: VERIFYING_BINDINGS,
          outboundService: async (request) => {
            const response = await base(request);
            return new URL(request.url).pathname.endsWith('/optin') ? fail() : response;
          },
        });
        try {
          const response = await post(local, email, '198.51.100.86', PASSED);
          const body = await response.json();
          await local.drain();

          assert.equal(response.status, 200);
          assert.equal(body.success, true);
          assert.equal(body.status, 'confirmation_required');
          assert.equal(resends(store).length, 1);
          const stored = await state(await local.coordinator(email));
          assert.equal(stored.pending, null, 'a failed resend must not leave retry work');
          assert.equal(stored.alarm, null);
        } finally {
          await local.dispose();
        }
      });
    }

    it('sends nothing when the lookup carries no usable id', async () => {
      const email = 'invariant-resend-no-id@example.com';
      const store = createProviderStub();
      store.subscribers.set(email, unconfirmed(email, '../../admin'));
      const local = await startRuntime({ extraBindings: VERIFYING_BINDINGS, outboundService: store.handler });
      try {
        const body = await (await post(local, email, '198.51.100.87', PASSED)).json();
        await local.drain();

        assert.equal(body.status, 'confirmation_required');
        assert.equal(resends(store).length, 0);
      } finally {
        await local.dispose();
      }
    });

    it('sends nothing under single opt-in', async () => {
      const email = 'invariant-resend-single@example.com';
      const store = createProviderStub();
      store.subscribers.set(email, unconfirmed(email));
      const local = await startRuntime({ extraBindings: { ...PROVIDER_BINDINGS, ...CHALLENGE_BINDINGS }, outboundService: store.handler });
      try {
        await (await post(local, email, '198.51.100.88', PASSED)).json();
        await local.drain();
        assert.equal(resends(store).length, 0);
      } finally {
        await local.dispose();
      }
    });
  });
});

describe('blocked addresses', () => {
  it('refuses a blocked caller before any provider call', async () => {
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, BLOCKED_IPS: '203.0.113.9, 2001:db8::9' },
      outboundService: store.handler,
    });
    try {
      for (const ip of ['203.0.113.9', '2001:db8::9']) {
        const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
          body: JSON.stringify({ email: 'invariant-blocked@example.com' }),
        });
        await response.json();
        assert.equal(response.status, 429);
      }
      await local.drain();
      assert.equal(store.calls.length, 0);
    } finally {
      await local.dispose();
    }
  });
});

describe('confirming from the blog', () => {
  const UUID = '0d8f6a52-3c1e-4b7a-9f10-2a6c5e7b1d34';
  const post = (local, token, ip) => local.runtime.dispatchFetch('http://localhost/api/confirm', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
    body: JSON.stringify({ token }),
  });

  // Both answers are HTTP 200 from Listmonk's message template; only the title differs.
  const page = (title, message) => `<!doctype html><html><head><title>${title} - Newsletter</title></head>`
    + `<body><h2>${title}</h2><div>${message}</div></body></html>`;
  const answering = (store, answer) => async (request) => {
    const response = await store.handler(request);
    return new URL(request.url).pathname.startsWith('/subscription/optin/')
      ? new Response(answer, { status: 200, headers: { 'content-type': 'text/html' } })
      : response;
  };

  it('confirms through the public opt-in route', async () => {
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: PROVIDER_BINDINGS,
      outboundService: answering(store, page('Confirmed', 'Subscribed successfully.')),
    });
    try {
      const response = await post(local, UUID, '198.51.100.90');
      assert.deepEqual(await response.json(), { success: true });
      const call = store.calls.find((entry) => entry.path === `/subscription/optin/${UUID}`);
      assert.equal(call.method, 'POST');
      assert.equal(call.body, 'confirm=true');
    } finally {
      await local.dispose();
    }
  });

  for (const [name, answer] of [
    ['Listmonk\'s "No subscriptions" page', page('No subscriptions', 'There are no subscriptions to confirm.')],
    ['an error page answered with 200', page('Error', 'Confirmed nothing.')],
    ['a page that only mentions the word', '<p>Confirmed</p>'],
    ['a longer title', page('Not Confirmed', '')],
    ['an empty body', ''],
    ['JSON', '{"data":true}'],
  ]) {
    it(`answers neutrally for ${name}`, async () => {
      const store = createProviderStub();
      const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: answering(store, answer) });
      try {
        const response = await post(local, UUID, '198.51.100.93');
        assert.equal(response.status, 200);
        assert.deepEqual(await response.json(), {
          success: false,
          status: 'nothing_to_confirm',
          error: 'This link has already been used or the subscription has ended.',
        });
      } finally {
        await local.dispose();
      }
    });
  }

  it('matches the title markup of the template production serves', () => {
    const template = readFileSync(new URL('../../../listmonk/static/public/templates/message.html', import.meta.url), 'utf8');
    assert.match(template, /<h2>\{\{ \.Data\.Title \}\}<\/h2>/);
    assert.match(template, /eq \.Data\.Title "Confirmed"/);
  });

  it('never passes a malformed id to the provider', async () => {
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      for (const token of ['', '../../api/subscribers', `${UUID}/x`, 'not-a-uuid']) {
        const response = await post(local, token, '198.51.100.91');
        await response.json();
        assert.equal(response.status, 400);
      }
      assert.equal(store.calls.length, 0);
    } finally {
      await local.dispose();
    }
  });

  it('reports a provider failure instead of success', async () => {
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: PROVIDER_BINDINGS,
      outboundService: async () => new Response('down', { status: 500 }),
    });
    try {
      const response = await post(local, UUID, '198.51.100.92');
      const body = await response.json();
      assert.equal(response.status, 502);
      assert.equal(body.success, false);
    } finally {
      await local.dispose();
      assert.equal(store.calls.length, 0);
    }
  });

  it('refuses a blocked caller', async () => {
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, BLOCKED_IPS: '203.0.113.10' },
      outboundService: store.handler,
    });
    try {
      const response = await post(local, UUID, '203.0.113.10');
      await response.json();
      assert.equal(response.status, 429);
      assert.equal(store.calls.length, 0);
    } finally {
      await local.dispose();
    }
  });
});

describe('the welcome after a confirmation', () => {
  const UUID = '7b0f2c1e-58a4-4d36-8e92-c4d1a6f3b905';
  const WELCOME_BINDINGS = { ...PROVIDER_BINDINGS, DOUBLE_OPTIN: 'on' };
  const row = (email, overrides = {}) => ({
    id: 77, uuid: UUID, email, status: 'enabled',
    lists: [{ id: LIST_ID, subscription_status: 'confirmed' }], ...overrides,
  });
  const welcomes = (store) => store.calls.filter((call) => call.method === 'POST' && call.path === '/api/tx');
  const lookupByUuid = (request) => decodeURIComponent(new URL(request.url).search).includes(`subscribers.uuid = '${UUID}'`);

  /** Listmonk confirms every time unless `confirms` says otherwise; `found` answers the lookup by id. */
  async function start({ found, confirms = () => true, tx, bindings = WELCOME_BINDINGS }) {
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: bindings,
      outboundService: async (request) => {
        const url = new URL(request.url);
        const response = await store.handler(request);
        if (url.pathname.startsWith('/subscription/optin/')) {
          return new Response(`<h2>${confirms() ? 'Confirmed' : 'No subscriptions'}</h2>`, { status: 200 });
        }
        if (url.pathname === '/api/subscribers' && request.method === 'GET' && lookupByUuid(request)) return found();
        if (url.pathname === '/api/tx' && tx) return tx();
        return response;
      },
    });
    const confirm = async (ip) => {
      const response = await local.runtime.dispatchFetch('http://localhost/api/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
        body: JSON.stringify({ token: UUID }),
      });
      const body = await response.json();
      await local.drain();
      return { status: response.status, body };
    };
    return { store, local, confirm };
  }
  const answer = (...rows) => () => Response.json({ data: { results: rows, total: rows.length } });

  it('goes to the confirmed address with the latest issue and an unsubscribe link', async () => {
    const email = 'welcome-first@example.com';
    const { store, local, confirm } = await start({ found: answer(row(email)) });
    try {
      const bucket = await local.runtime.getR2Bucket('R2_BUCKET');
      await bucket.put('newsletter/newsletter-2026-11.html', 'x');
      await bucket.put('newsletter/newsletter-2026-12.html', 'x');
      assert.deepEqual(await confirm('198.51.100.120'), { status: 200, body: { success: true } });

      assert.equal(welcomes(store).length, 1);
      const sent = JSON.parse(welcomes(store)[0].body);
      assert.equal(sent.subscriber_email, email);
      assert.equal(sent.template_id, 5);
      assert.deepEqual(sent.headers, [{ 'Reply-To': 'hi@philippdubach.com' }]);
      assert.equal(sent.data.latest_newsletter_url, 'https://static.philippdubach.com/newsletter/newsletter-2026-12.html');
      const link = new URL(sent.data.unsubscribe_url);
      assert.equal(link.pathname, '/api/unsubscribe');
      assert.equal(link.searchParams.get('email'), email);
      assert.equal(link.searchParams.get('token'), tokenFor(email));
    } finally {
      await local.dispose();
    }
  });

  it('is sent once when Listmonk reports the confirmation twice, even at the same time', async () => {
    const { store, local, confirm } = await start({ found: answer(row('welcome-twice@example.com')) });
    try {
      await Promise.all([confirm('198.51.100.121'), confirm('198.51.100.122')]);
      await confirm('198.51.100.123');
      assert.equal(welcomes(store).length, 1);
    } finally {
      await local.dispose();
    }
  });

  it('is not repeated after a failed send, and the reader still sees success', async () => {
    const { store, local, confirm } = await start({
      found: answer(row('welcome-fails@example.com')),
      tx: () => new Response('{"message":"boom"}', { status: 500 }),
    });
    try {
      for (const ip of ['198.51.100.124', '198.51.100.125']) {
        assert.deepEqual(await confirm(ip), { status: 200, body: { success: true } });
      }
      assert.equal(welcomes(store).length, 1);
      assert.equal(store.calls.filter((call) => call.path === '/v1/send').length, 0, 'no Plunk fallback');
    } finally {
      await local.dispose();
    }
  });

  it('is not sent when there was nothing to confirm', async () => {
    const { store, local, confirm } = await start({ found: answer(row('welcome-nothing@example.com')), confirms: () => false });
    try {
      assert.equal((await confirm('198.51.100.126')).body.status, 'nothing_to_confirm');
      assert.equal(welcomes(store).length, 0);
    } finally {
      await local.dispose();
    }
  });

  it('is not sent to an address that has asked to leave', async () => {
    const email = 'welcome-left@example.com';
    const { store, local, confirm } = await start({ found: answer(row(email)) });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/unsubscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.127' },
        body: JSON.stringify({ email, token: tokenFor(email) }),
      });
      await response.json();
      await confirm('198.51.100.128');
      assert.equal(welcomes(store).length, 0);
    } finally {
      await local.dispose();
    }
  });

  for (const [name, found] of [
    ['a failed lookup', () => new Response('down', { status: 503 })],
    ['no match', answer()],
    ['two rows', answer(row('a@example.com'), row('b@example.com'))],
    ['a row for another id', answer(row('a@example.com', { uuid: '00000000-0000-4000-8000-000000000000' }))],
    ['a blocklisted subscriber', answer(row('a@example.com', { status: 'blocklisted' }))],
    ['a subscription that is still unconfirmed', answer(row('a@example.com', { lists: [{ id: LIST_ID, subscription_status: 'unconfirmed' }] }))],
    ['a confirmation on another list', answer(row('a@example.com', { lists: [{ id: 99, subscription_status: 'confirmed' }] }))],
  ]) {
    it(`is not sent on ${name}, and the reader still sees success`, async () => {
      const { store, local, confirm } = await start({ found });
      try {
        assert.deepEqual(await confirm('198.51.100.129'), { status: 200, body: { success: true } });
        assert.equal(welcomes(store).length, 0);
      } finally {
        await local.dispose();
      }
    });
  }

  it('fills every field the welcome template reads', () => {
    const template = readFileSync(new URL('../../../listmonk/templates/welcome.html', import.meta.url), 'utf8');
    const fields = new Set([...template.matchAll(/\.Tx\.Data\.(\w+)/g)].map((match) => match[1]));
    assert.deepEqual([...fields].sort(), ['latest_newsletter_url', 'unsubscribe_url']);
  });

  for (const [name, bindings] of [
    ['under single opt-in', PROVIDER_BINDINGS],
    ['without a template id', { ...WELCOME_BINDINGS, LISTMONK_WELCOME_TEMPLATE_ID: '' }],
  ]) {
    it(`is off ${name}`, async () => {
      const { store, local, confirm } = await start({ found: answer(row('welcome-off@example.com')), bindings });
      try {
        assert.deepEqual((await confirm('198.51.100.130')).body, { success: true });
        assert.equal(welcomes(store).length, 0);
      } finally {
        await local.dispose();
      }
    });
  }
});

describe('the public subscriber count', () => {
  it('counts only confirmed subscribers', async () => {
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscriber-count');
      await response.json();
      const lookup = store.calls.find((call) => call.path === '/api/subscribers' && call.search.includes('list_id'));
      const params = new URLSearchParams(lookup.search);
      assert.equal(params.get('list_id'), String(LIST_ID));
      assert.equal(params.get('subscription_status'), 'confirmed');
    } finally {
      await local.dispose();
    }
  });
});

describe('the KV shadow record', () => {
  it('keeps the first signup record when the address is submitted again', async () => {
    const email = 'invariant-first-record@example.com';
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: PROVIDER_BINDINGS, outboundService: store.handler });
    const signup = async (ip, agent, cf, headers = {}) => {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip, 'User-Agent': agent, ...headers },
        body: JSON.stringify({ email }),
        cf,
      });
      await response.json();
      await local.drain();
    };
    try {
      await signup('198.51.100.60', 'first-client', { asn: 64500, asOrganization: 'First Network', httpProtocol: 'HTTP/1.1' });
      const kv = await local.runtime.getKVNamespace('NEWSLETTER_SUBSCRIBERS');
      const first = await kv.get(email);
      const { timestamp, seq, ...evidence } = JSON.parse(first);
      assert.deepEqual(evidence, {
        ip: '198.51.100.60', userAgent: 'first-client', asn: 64500, asOrganization: 'First Network',
        secChUa: false, httpProtocol: 'HTTP/1.1', verified: false,
      });
      assert.ok(Math.abs(Date.parse(timestamp) - Date.now()) < 5000);

      await signup('198.51.100.61', 'second-client', { asn: 64501, asOrganization: 'Second Network', httpProtocol: 'HTTP/2' },
        { 'Sec-CH-UA': '"Chromium";v="124"' });
      assert.equal(await kv.get(email), first, 'a repeat signup must not rewrite the consent record');
    } finally {
      await local.dispose();
    }
  });
});

describe('the signup challenge', () => {
  const ENFORCED = {
    ...PROVIDER_BINDINGS, ...CHALLENGE_BINDINGS, DOUBLE_OPTIN: 'on', TURNSTILE: 'on',
    ADMIN_TOKEN: 'runtime-suite-admin-token',
  };
  const siteverifies = (store) => store.calls.filter((call) => call.path === '/turnstile/v0/siteverify');
  const listmonk = (store) => store.calls.filter((call) => call.path !== '/turnstile/v0/siteverify');

  async function withChallenge(check) {
    const store = createProviderStub();
    const local = await startRuntime({ extraBindings: ENFORCED, outboundService: store.handler });
    const post = async (email, fields = {}, headers = {}) => {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': nextIP(), ...headers },
        body: JSON.stringify({ email, ...fields }),
      });
      const body = await response.json();
      await local.drain();
      return { status: response.status, body };
    };
    try {
      await check({ store, local, post });
    } finally {
      await local.dispose();
    }
  }

  for (const [name, fields, status, calls] of [
    ['no token', {}, 'challenge_required', 0],
    ['a token siteverify rejects', { 'cf-turnstile-response': 'forged' }, 'challenge_failed', 1],
    ...Object.keys(FOREIGN_TOKENS).map((token) =>
      [`a valid token for ${token.replace('runtime-suite-', '').replace('-', ' ')}`, { 'cf-turnstile-response': token }, 'challenge_failed', 1]),
  ]) {
    it(`refuses ${name} and leaves no trace of the address`, async () => {
      const email = `invariant-challenge-${name.replace(/[^a-z]+/g, '-')}@example.com`;
      await withChallenge(async ({ store, local, post }) => {
        const answer = await post(email, fields);

        assert.equal(answer.status, 400);
        assert.equal(answer.body.success, false);
        assert.equal(answer.body.status, status);
        assert.equal(siteverifies(store).length, calls);
        assert.equal(listmonk(store).length, 0, 'no lookup, no create, so no mail');
        const state = await (await (await local.coordinator(email)).fetch('https://coordinator/state')).json();
        assert.equal(state.intent, null, 'a refused caller records no intent');
        assert.equal(state.alarm, null);
        assert.equal(await local.kv.get(email), null);
      });
    });
  }

  it('creates the subscriber once the token passes, and records the verdict', async () => {
    const email = 'invariant-challenge-passed@example.com';
    await withChallenge(async ({ store, local, post }) => {
      const answer = await post(email, { 'cf-turnstile-response': PASSING_TOKEN });

      assert.equal(answer.status, 200);
      assert.equal(answer.body.status, 'confirmation_required');
      assert.equal(siteverifies(store).length, 1);
      assert.equal(store.mutations().length, 1);
      assert.equal(JSON.parse(await local.kv.get(email)).verified, true);
    });
  });

  it('accepts the operator token without a challenge', async () => {
    const email = 'invariant-challenge-operator@example.com';
    await withChallenge(async ({ store, local, post }) => {
      const answer = await post(email, {}, { Authorization: `Bearer ${ENFORCED.ADMIN_TOKEN}` });

      assert.equal(answer.status, 200);
      assert.equal(siteverifies(store).length, 0);
      assert.equal(store.mutations().length, 1);
      assert.equal(JSON.parse(await local.kv.get(email)).verified, true);
    });
  });

  it('refuses every signup with a 503 when the hostname list is missing', async () => {
    const email = 'invariant-challenge-no-hostnames@example.com';
    const store = createProviderStub();
    const { TURNSTILE_HOSTNAMES, ...withoutHostnames } = ENFORCED;
    const local = await startRuntime({ extraBindings: withoutHostnames, outboundService: store.handler });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': nextIP() },
        body: JSON.stringify({ email, 'cf-turnstile-response': PASSING_TOKEN }),
      });
      const body = await response.json();
      await local.drain();

      assert.equal(response.status, 503);
      assert.equal(body.status, 'challenge_unavailable');
      assert.equal(store.calls.length, 0, 'the token is not spent and the provider is not reached');
      assert.equal(await local.kv.get(email), null);
    } finally {
      await local.dispose();
    }
  });

  for (const token of Object.keys(FOREIGN_TOKENS)) {
    it(`accepts ${token} as an unverified signup while enforcement is off`, async () => {
      const email = `invariant-challenge-dark-${token}@example.com`;
      const store = createProviderStub();
      const local = await startRuntime({
        scheduler: true,
        extraBindings: { ...PROVIDER_BINDINGS, ...CHALLENGE_BINDINGS, DOUBLE_OPTIN: 'on', TURNSTILE: 'off' },
        outboundService: store.handler,
      });
      try {
        const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': nextIP() },
          body: JSON.stringify({ email, 'cf-turnstile-response': token }),
        });
        const body = await response.json();
        await local.drain();

        assert.equal(response.status, 200);
        assert.equal(body.status, 'confirmation_required');
        assert.equal(siteverifies(store).length, 1);
        assert.equal(JSON.parse(await local.kv.get(email)).verified, false);
        // Unverified, so the one-mail rule applies: no reminder is armed.
        const state = await (await (await local.coordinator(email)).fetch('https://coordinator/state')).json();
        assert.equal(state.reminder, null);
      } finally {
        await local.dispose();
      }
    });
  }

  it('records a signup as unverified while enforcement is off', async () => {
    const email = 'invariant-challenge-dark@example.com';
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, ...CHALLENGE_BINDINGS, TURNSTILE: 'off' },
      outboundService: store.handler,
    });
    try {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': nextIP() },
        body: JSON.stringify({ email }),
      });
      await response.json();
      await local.drain();

      assert.equal(response.status, 200);
      assert.equal(siteverifies(store).length, 0);
      assert.equal(JSON.parse(await local.kv.get(email)).verified, false);
    } finally {
      await local.dispose();
    }
  });
});

describe('the signup report', () => {
  const ADMIN_TOKEN = 'runtime-suite-admin-token';

  it('reads the records workerd stored and flags a repeated source', async () => {
    const store = createProviderStub();
    const local = await startRuntime({
      extraBindings: { ...PROVIDER_BINDINGS, ADMIN_TOKEN },
      outboundService: store.handler,
    });
    const signup = async (email, ip, agent) => {
      const response = await local.runtime.dispatchFetch('http://localhost/api/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip, 'User-Agent': agent },
        body: JSON.stringify({ email }),
        cf: { asn: 64500, asOrganization: 'Runtime Suite Hosting', httpProtocol: 'HTTP/1.1' },
      });
      await response.json();
      await local.drain();
    };
    const report = (headers = {}) => local.runtime.dispatchFetch('http://localhost/api/signup-stats', { headers });
    try {
      for (const n of [1, 2, 3]) await signup(`invariant-report-${n}@example.com`, '198.51.100.70', `report-agent-${n}`);
      // Worker bookkeeping in the same namespace is not a signup.
      await local.kv.put('cache:subscriber_count', { count: 10, display: '10+' });

      const refused = await report();
      assert.equal(refused.status, 401);
      await refused.json();

      const response = await report({ Authorization: `Bearer ${ADMIN_TOKEN}` });
      const text = await response.text();
      const body = JSON.parse(text);

      assert.equal(response.status, 200);
      assert.equal(body.records, 3);
      for (const window of ['24h', '7d']) {
        assert.equal(body.windows[window].signups, 3);
        assert.equal(body.windows[window].unverified, 3);
        assert.deepEqual(body.windows[window].byIp, [{ ip: '198.51.100.70', count: 3 }]);
        assert.deepEqual(body.windows[window].byAsn, [{ asn: 64500, asOrganization: 'Runtime Suite Hosting', count: 3 }]);
        assert.equal(body.windows[window].byUserAgent.length, 3);
        assert.equal(body.windows[window].withoutSecChUa, 3);
        assert.deepEqual(body.windows[window].byHttpProtocol, [{ httpProtocol: 'HTTP/1.1', count: 3 }]);
      }
      assert.equal(body.recent.length, 3);
      const { timestamp, userAgent, ...row } = body.recent[0];
      assert.deepEqual(row, {
        ip: '198.51.100.70', asn: 64500, asOrganization: 'Runtime Suite Hosting',
        secChUa: false, httpProtocol: 'HTTP/1.1', verified: false,
      });
      assert.match(userAgent, /^report-agent-[123]$/);
      assert.equal(body.recentTruncated, false);
      assert.deepEqual(body.alert.reasons, [{ rule: 'ip_24h', ip: '198.51.100.70', count: 3 }]);
      assert.equal(body.alert.triggered, true);
      assert.ok(!text.includes('@example.com'), 'the report carries no address');
    } finally {
      await local.dispose();
    }
  });
});
