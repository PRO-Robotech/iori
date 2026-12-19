"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const source = readFileSync(join(__dirname, "../files/auth.js"), "utf8");
const origin = "https://kaname-helm.test";

function browser(path, responses, secondFactor = false) {
  const elements = {};
  const actions = [];
  const calls = [];
  const pageEvents = {};
  const getElementById = id => elements[id] ??= {
    elements: { email: { value: "synthetic@kaname-helm.test" }, password: { value: "test-password" },
      otp: { value: "" }, code: { value: "ABCDEFGHIJ", focus() {} },
      newPassword: { value: "" }, confirmPassword: { value: "" } },
    events: {},
    hidden: true,
    children: [],
    replaceChildren() { this.children = []; },
    append(child) { this.children.push(child); },
    addEventListener(name, listener) { this.events[name] = listener; },
  };
  for (const id of ["credentials", "password-recovery"]) {
    const { email, password } = getElementById(id).elements;
    email.focus = password.focus = () => {};
  }
  vm.runInNewContext(source, {
    URL,
    AbortController,
    window: { addEventListener: (name, listener) => { pageEvents[name] = listener; } },
    document: { getElementById, body: { dataset: { secondFactor: String(secondFactor) } }, createElement: () => ({}) },
    location: {
      pathname: new URL(path, origin).pathname, href: origin + path, origin,
      assign: value => actions.push(value), reload: () => actions.push("reload"),
    },
    fetch: async (url, options) => {
      assert.equal(options.credentials, "same-origin");
      assert.equal(options.redirect, "error");
      assert.equal(options.cache, "no-store");
      assert.equal(options.signal.aborted, false);
      assert.match(url, /^\/iam\/v1\/auth\//);
      if (options.method === "POST") assert.equal(options.headers["Content-Type"], "application/json");
      calls.push({ url, method: options.method ?? "GET", body: JSON.parse(options.body ?? "null") });
      const response = responses.shift();
      assert.ok(response);
      return typeof response === "function" ? { ok: true, json: response } : response;
    },
  });
  return { elements, actions, calls, pageEvents };
}

function submit(element) {
  element.events.submit({ preventDefault() {} });
  return new Promise(resolve => setImmediate(resolve));
}

function click(element) {
  element.events.click();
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

const levelTwoTarget = origin + "/iam/v1/authorize?state=test-state&client_id=portal&acr_values=2";
const levelTwoLogin = "/login?returnTo=" + encodeURIComponent(levelTwoTarget);
const freshPasswordSession = { session: { emailVerified: true, assuranceLevel: "1" } };
const levelTwoSession = { session: { emailVerified: true, assuranceLevel: "2" } };
const setupKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZA23456";
const backupCodes = [..."0123456789"].map(digit => digit + "1234-56789");
const newFactor = { totp: { enrolled: false }, accessKeys: { available: false } };

test("new user sets up an authenticator and saves backup codes before resuming OAuth", async () => {
  const b = browser(levelTwoLogin, [
    async () => ({ csrfToken: "login-csrf" }),
    async () => freshPasswordSession,
    async () => newFactor,
    async () => ({ csrfToken: "enroll-csrf" }),
    async () => ({ secret: setupKey, otpauthUri: "otpauth://totp/Kaname?secret=" + setupKey }),
    async () => ({ csrfToken: "confirm-csrf" }),
    async () => ({ ...levelTwoSession, backupCodes }),
  ], true);
  await submit(b.elements.credentials);
  assert.equal(b.elements["second-factor-setup"].hidden, false);
  assert.equal(b.elements["skip-totp"].hidden, true);
  assert.equal(b.elements["totp-secret"].textContent, undefined);
  assert.deepEqual(b.actions, []);
  await click(b.elements["enroll-totp"]);
  assert.equal(b.elements["totp-secret"].textContent, setupKey);
  assert.equal(b.elements["totp-confirm"].hidden, false);
  assert.equal(b.elements["switch-factor"].hidden, true);
  b.elements["totp-confirm"].elements.code.value = "987654";
  await submit(b.elements["totp-confirm"]);
  assert.deepEqual(b.calls.slice(2), [
    { url: "/iam/v1/auth/second-factor", method: "GET", body: null },
    { url: "/iam/v1/auth/csrf?form=second-factor", method: "GET", body: null },
    { url: "/iam/v1/auth/second-factor/enroll", method: "POST", body: { csrfToken: "enroll-csrf" } },
    { url: "/iam/v1/auth/csrf?form=second-factor", method: "GET", body: null },
    { url: "/iam/v1/auth/second-factor/confirm", method: "POST", body: { code: "987654", csrfToken: "confirm-csrf" } },
  ]);
  assert.equal(b.elements["totp-confirm"].elements.code.value, "");
  assert.equal(b.elements["totp-secret"].textContent, "");
  assert.equal(b.elements["backup-codes"].hidden, false);
  assert.deepEqual(b.elements["backup-code-list"].children.map(item => item.textContent), backupCodes);
  assert.deepEqual(b.actions, []);
  await click(b.elements["codes-saved"]);
  assert.equal(b.elements["backup-codes"].hidden, true);
  assert.deepEqual(b.elements["backup-code-list"].children, []);
  assert.deepEqual(b.actions, [levelTwoTarget]);
});

test("confirmed email allows optional setup without an OAuth request", async () => {
  const b = browser("/verification", [
    async () => ({ csrfToken: "verify-csrf" }),
    async () => freshPasswordSession,
    async () => newFactor,
  ], true);
  await submit(b.elements.verification);
  assert.equal(b.elements["second-factor-setup"].hidden, false);
  assert.equal(b.elements["skip-totp"].hidden, false);
  await click(b.elements["skip-totp"]);
  assert.equal(b.elements["second-factor-setup"].hidden, true);
  assert.match(b.elements.status.textContent, /Вход в Kaname выполнен/);
  assert.deepEqual(b.actions, []);
});

test("already enrolled users step up with their authenticator without replacing the key", async () => {
  const b = browser(levelTwoLogin, [
    async () => ({ csrfToken: "login-csrf" }),
    async () => freshPasswordSession,
    async () => ({ totp: { enrolled: true }, accessKeys: { available: false } }),
    async () => ({ csrfToken: "step-up-csrf" }),
    async () => levelTwoSession,
  ], true);
  await submit(b.elements.credentials);
  assert.equal(b.elements["totp-confirm"].hidden, false);
  assert.equal(b.elements["totp-key"].hidden, true);
  b.elements["totp-confirm"].elements.code.value = "987654";
  await submit(b.elements["totp-confirm"]);
  assert.deepEqual(b.calls.slice(3), [
    { url: "/iam/v1/auth/csrf?form=step-up", method: "GET", body: null },
    { url: "/iam/v1/auth/step-up", method: "POST", body: { method: "totp", code: "987654", csrfToken: "step-up-csrf" } },
  ]);
  assert.deepEqual(b.actions, [levelTwoTarget]);
});

test("an enrolled user can trade one native backup code for assurance level 2", async () => {
  const b = browser(levelTwoLogin, [
    async () => ({ csrfToken: "login-csrf" }), async () => freshPasswordSession,
    async () => ({ totp: { enrolled: true }, accessKeys: { available: false } }),
    async () => ({ csrfToken: "backup-csrf" }), async () => freshPasswordSession,
    async () => ({ csrfToken: "retry-csrf" }), async () => levelTwoSession,
  ], true);
  await submit(b.elements.credentials);
  assert.equal(b.elements["switch-factor"].hidden, false);
  const form = b.elements["totp-confirm"];
  form.elements.code.value = "987654";
  await click(b.elements["switch-factor"]);
  assert.equal(form.elements.code.value, "");
  assert.equal(b.elements["factor-label"].textContent, "Резервный код");
  form.elements.code.value = "01234-5678I";
  await submit(form);
  assert.equal(b.calls.length, 3);
  assert.equal(form.elements.code.value, "");
  form.elements.code.value = "0a123-45678";
  await submit(form);
  assert.deepEqual(b.calls.slice(3), [
    { url: "/iam/v1/auth/csrf?form=step-up", method: "GET", body: null },
    { url: "/iam/v1/auth/step-up", method: "POST", body: { method: "lookup_secret", code: "0a12345678", csrfToken: "backup-csrf" } },
  ]);
  assert.equal(form.elements.code.value, "");
  assert.deepEqual(b.actions, []);
  assert.match(b.elements.status.textContent, /Kaname не подтвердил второй фактор/);
  form.elements.code.value = "0X12345679";
  await submit(form);
  assert.equal(b.calls.at(-1).body.method, "lookup_secret");
  assert.deepEqual(b.actions, [levelTwoTarget]);
});

test("TOTP refusals preserve the OAuth request, redact details and clear the page on exit", async () => {
  const b = browser(levelTwoLogin, [
    async () => ({ csrfToken: "login-csrf" }),
    async () => freshPasswordSession,
    async () => newFactor,
    async () => ({ csrfToken: "enroll-csrf" }),
    async () => ({ secret: setupKey }),
    async () => ({ csrfToken: "confirm-csrf" }),
    { ok: false, status: 401, json: async () => assert.fail("refusal body must never be displayed") },
  ], true);
  await submit(b.elements.credentials);
  await click(b.elements["enroll-totp"]);
  b.elements["totp-confirm"].elements.code.value = "987654";
  await submit(b.elements["totp-confirm"]);
  assert.match(b.elements.status.textContent, /Kaname отклонил запрос/);
  assert.equal(b.elements["totp-confirm"].elements.code.value, "");
  assert.equal(b.elements["totp-secret"].textContent, setupKey);
  assert.deepEqual(b.actions, []);
  b.pageEvents.pagehide();
  assert.equal(b.elements["totp-secret"].textContent, "");
  assert.equal(b.elements["totp-confirm"].hidden, true);
  b.pageEvents.pageshow({ persisted: true });
  assert.deepEqual(b.actions, ["reload"]);
});

test("password recovery uses two native forms, closes the recovery session and requires a fresh password and factor", async () => {
  const target = origin + "/iam/v1/authorize?state=synthetic&acr_values=1";
  const b = browser("/login?returnTo=" + encodeURIComponent(target), [
    async () => ({ csrfToken: "request-csrf" }), async () => ({ nextStep: "untrusted response copy" }),
    async () => ({ csrfToken: "complete-csrf" }), async () => freshPasswordSession,
    async () => ({ csrfToken: "logout-csrf" }), async () => ({}),
    async () => ({ csrfToken: "login-csrf" }), async () => freshPasswordSession,
    async () => ({ totp: { enrolled: true }, accessKeys: { available: false } }),
    async () => ({ csrfToken: "step-up-csrf" }), async () => levelTwoSession,
  ], true);
  const credentials = b.elements.credentials;
  credentials.elements.otp.value = "987654";
  await click(b.elements["forgot-password"]);
  const recovery = b.elements["password-recovery"];
  assert.equal(credentials.hidden, true);
  assert.equal(credentials.elements.password.value, "");
  assert.equal(credentials.elements.otp.value, "");
  assert.equal(recovery.hidden, false);
  assert.equal(b.elements["recovery-fields"].disabled, true);
  assert.deepEqual(b.calls, []);
  await submit(recovery);
  assert.deepEqual(b.calls, [
    { url: "/iam/v1/auth/csrf?form=recovery", method: "GET", body: null },
    { url: "/iam/v1/auth/recovery", method: "POST",
      body: { email: "synthetic@kaname-helm.test", csrfToken: "request-csrf" } },
  ]);
  assert.equal(b.elements["recovery-fields"].disabled, false);
  assert.equal(b.elements.status.textContent, "Если для этого адреса доступно восстановление, Kaname пришлёт письмо с кодом.");
  const { code, newPassword, confirmPassword } = recovery.elements;
  code.value = "AA123-45678";
  newPassword.value = confirmPassword.value = "synthetic-new-password";
  await submit(recovery);
  assert.deepEqual(b.calls.slice(2), [
    { url: "/iam/v1/auth/csrf?form=recovery-complete", method: "GET", body: null },
    { url: "/iam/v1/auth/recovery/complete", method: "POST",
      body: { email: "synthetic@kaname-helm.test", code: "AA123-45678", newPassword: "synthetic-new-password", csrfToken: "complete-csrf" } },
    { url: "/iam/v1/auth/csrf?form=logout", method: "GET", body: null },
    { url: "/iam/v1/auth/logout", method: "POST", body: { csrfToken: "logout-csrf" } },
  ]);
  assert.deepEqual([code.value, newPassword.value, confirmPassword.value], ["", "", ""]);
  assert.equal(recovery.hidden, true);
  assert.equal(credentials.hidden, false);
  assert.equal(credentials.elements.password.value, "");
  assert.deepEqual(b.actions, []);
  credentials.elements.password.value = "synthetic-new-password";
  await submit(credentials);
  assert.equal(b.calls[7].url, "/iam/v1/auth/login");
  assert.equal(b.calls[7].body.password, "synthetic-new-password");
  assert.equal(b.elements["totp-confirm"].hidden, false);
  assert.deepEqual(b.actions, []);
  b.elements["totp-confirm"].elements.code.value = "987654";
  await submit(b.elements["totp-confirm"]);
  assert.deepEqual(b.actions, [target]);
});

test("password confirmation, server refusal, restart and leaving the page clear recovery secrets", async () => {
  const b = browser(levelTwoLogin, [
    async () => ({ csrfToken: "first-request-csrf" }), async () => ({ nextStep: "synthetic continuation" }),
    async () => ({ csrfToken: "complete-csrf" }),
    { ok: false, status: 401, json: async () => assert.fail("refusal body must never be displayed") },
    async () => ({ csrfToken: "second-request-csrf" }), async () => ({ nextStep: "synthetic continuation" }),
  ], true);
  await click(b.elements["forgot-password"]);
  const recovery = b.elements["password-recovery"];
  const { code, newPassword, confirmPassword } = recovery.elements;
  await submit(recovery);
  code.value = "AA123-45678";
  newPassword.value = "synthetic-new-password";
  confirmPassword.value = "different-password";
  await submit(recovery);
  assert.equal(b.calls.length, 2);
  assert.match(b.elements.status.textContent, /не совпадают/);
  assert.deepEqual([code.value, newPassword.value, confirmPassword.value], ["", "", ""]);
  code.value = "AA123-45678";
  newPassword.value = confirmPassword.value = "synthetic-new-password";
  await submit(recovery);
  assert.equal(b.calls.length, 4);
  assert.match(b.elements.status.textContent, /код из последнего письма или запросите новый/);
  assert.equal(recovery.hidden, false);
  assert.deepEqual([code.value, newPassword.value, confirmPassword.value], ["", "", ""]);
  await click(b.elements["recovery-again"]);
  assert.equal(b.elements["recovery-fields"].disabled, true);
  assert.equal(b.calls.length, 4);
  await submit(recovery);
  assert.equal(b.calls[5].url, "/iam/v1/auth/recovery");
  code.value = "BB123-45678";
  newPassword.value = confirmPassword.value = "synthetic-new-password";
  b.pageEvents.pagehide();
  assert.deepEqual([code.value, newPassword.value, confirmPassword.value], ["", "", ""]);
  b.pageEvents.pageshow({ persisted: true });
  assert.deepEqual(b.actions, ["reload"]);
});
