"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const source = readFileSync(join(__dirname, "../files/auth.js"), "utf8");
const origin = "https://kaname-helm.test";

function browser(path, responses) {
  const elements = {};
  const actions = [];
  const calls = [];
  const getElementById = id => elements[id] ??= {
    elements: { email: { value: "synthetic@kaname-helm.test" }, password: { value: "test-password" },
      otp: { value: "" }, code: { value: "ABCDEFGHIJ" } },
    events: {},
    addEventListener(name, listener) { this.events[name] = listener; },
  };
  vm.runInNewContext(source, {
    URL,
    document: { getElementById },
    location: { pathname: new URL(path, origin).pathname, href: origin + path, origin, assign: value => actions.push(value) },
    fetch: async (url, options) => {
      assert.equal(options.credentials, "same-origin");
      assert.equal(options.redirect, "error");
      assert.match(url, /^\/iam\/v1\/auth\//);
      calls.push({ url, method: options.method ?? "GET", body: JSON.parse(options.body ?? "null") });
      return { ok: true, json: responses.shift() };
    },
  });
  return { elements, actions, calls };
}

function submit(element) {
  element.events.submit({ preventDefault() {} });
  return new Promise(resolve => setImmediate(resolve));
}

test("registration uses its own CSRF kind and preserves the OAuth request on verification", async () => {
  const returnTo = origin + "/iam/v1/authorize?state=install-test";
  const b = browser("/registration?returnTo=" + encodeURIComponent(returnTo), [
    async () => ({ csrfToken: "registration-csrf" }),
    async () => ({ session: { emailVerified: false } }),
  ]);
  await submit(b.elements.credentials);
  assert.deepEqual(b.calls, [
    { url: "/iam/v1/auth/csrf?form=register", method: "GET", body: null },
    { url: "/iam/v1/auth/register", method: "POST",
      body: { email: "synthetic@kaname-helm.test", password: "test-password", csrfToken: "registration-csrf" } },
  ]);
  assert.equal(b.elements.credentials.elements.password.value, "");
  assert.equal(new URL(b.actions[0]).pathname, "/verification");
  assert.equal(new URL(b.actions[0]).searchParams.get("returnTo"), returnTo);
});

test("confirmation never follows an external, alternate-path, or ambiguous return URL", async () => {
  const destinations = ["//outside.test/iam/v1/authorize", "/other", "/iam/v1/authorize#fragment"];
  const queries = destinations.map(rejected => new URLSearchParams({ returnTo: rejected }).toString());
  queries.push("returnTo=/iam/v1/authorize?state=original&returnTo=/iam/v1/authorize");
  for (const query of queries) {
    const b = browser("/verification?" + query, [
      async () => ({ csrfToken: "confirmation-csrf" }),
      async () => ({ session: { emailVerified: true } }),
    ]);
    await submit(b.elements.verification);
    assert.equal(b.calls[0].url, "/iam/v1/auth/csrf?form=verify-email-confirm");
    assert.equal(b.calls[1].url, "/iam/v1/auth/verify-email/confirm");
    assert.deepEqual(b.calls[1].body, { code: "ABCDEFGHIJ", csrfToken: "confirmation-csrf" });
    assert.deepEqual(b.actions, []);
  }
});

test("verified sign-in resumes only the original same-origin authorization URL", async () => {
  const returnTo = origin + "/iam/v1/authorize?state=test-state&client_id=portal";
  const b = browser("/login?returnTo=" + encodeURIComponent(returnTo), [
    async () => ({ csrfToken: "login-csrf" }),
    async () => ({ session: { emailVerified: true } }),
  ]);
  await submit(b.elements.credentials);
  assert.equal(b.calls[1].url, "/iam/v1/auth/login");
  assert.deepEqual(b.actions, [returnTo]);
});

test("malformed backend replies do not expose response text in the form", async () => {
  const b = browser("/login", [async () => { throw new SyntaxError("token-like response data"); }]);
  await submit(b.elements.credentials);
  assert.equal(b.calls.length, 1);
  assert.equal(b.elements.status.textContent, "Не удалось связаться с Kaname.");
});
