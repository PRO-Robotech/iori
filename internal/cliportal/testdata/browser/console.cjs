// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

"use strict";

const assert = require("node:assert/strict");
const { chromium } = require("playwright-core");

const [origin, pin] = process.argv.slice(2);
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
assert.match(pin, /^[A-Za-z0-9+/]{43}=$/);

async function check(browser, name, width, height) {
    const context = await browser.newContext({ viewport: {width, height}, locale: "ru-RU" });
    const page = await context.newPage();
    await page.clock.install();
    const errors = [];
    let logins = 0;
    let catalogs = 0;
    let limitLogin = true;
    let expireCursor = true;
    let unorderedHistory = false;
    const project = "/console/projects/prj-test";
    const history = "/console/environments/ien-00000000000000001/catalog";
    const expectedFailures = new Set();
    page.setDefaultTimeout(8000);
    page.on("pageerror", error => errors.push(error.message));
    page.on("request", request => {
        if (request.headers().authorization) errors.push("API credential in the browser");
        if (request.url().includes("next_page")) errors.push("cursor in the URL");
        if (request.url().endsWith("/catalog")) catalogs++;
    });
    page.on("response", response => {
        if (response.url().startsWith(origin) && response.status() >= 400 &&
            !expectedFailures.delete(response.status() + " " + response.url()))
            errors.push("unexpected HTTP " + response.status() + " " + new URL(response.url()).pathname);
    });
    await context.route("**/*", async route => {
        const url = new URL(route.request().url());
        if (url.origin === origin) {
            if (url.pathname === project && limitLogin && route.request().method() === "POST") {
                limitLogin = false;
                expectedFailures.add("429 " + url.href);
                return route.fulfill({status: 429, headers: {"Retry-After": "60"}, body: ""});
            }
            if (url.pathname === project + "/catalog" && expireCursor && route.request().headers()["x-iori-page-token"]) {
                expireCursor = false;
                expectedFailures.add("400 " + url.href);
                return route.fulfill({status: 400, body: ""});
            }
            if (url.pathname === history && unorderedHistory) {
                const continuation = route.request().headers()["x-iori-page-token"];
                const json = {items: [{id: "9007199254740993", createdAt: "2026-12-21T10:00:00Z"}]};
                if (!continuation) json.next = "next_page_0123456789";
                return route.fulfill({json});
            }
            return route.continue();
        }
        if (url.origin === "https://kaname.test" && url.pathname === "/iam/v1/authorize") {
            logins++;
            const callback = new URL("/cli/v1/oauth/callback", origin);
            callback.searchParams.set("state", url.searchParams.get("state"));
            callback.searchParams.set("code", "qa." + url.searchParams.get("challenge"));
            return route.fulfill({status: 303, headers: {Location: callback.href}, body: ""});
        }
        errors.push("unexpected origin " + url.hostname);
        await route.abort();
    });
    const screens = new Set();
    async function inspect(screen) {
        screens.add(screen);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), screen + " overflow");
        assert.ok(await page.evaluate(() => !document.body.innerText.includes("test-bearer") &&
            !document.body.innerText.includes("specDigest") && !document.body.innerText.includes("sourceId") &&
            !document.cookie.includes("iori-revision") &&
            !localStorage.length && !sessionStorage.length), screen + " sensitive data in browser");
        if (process.env.IORI_BROWSER_SCREENSHOTS) {
            const path = require("node:path").join(process.env.IORI_BROWSER_SCREENSHOTS, name + "-" + screen + ".png");
            await page.screenshot({path, fullPage: true});
        }
    }
    const link = name => page.getByRole("link", {name, exact: true});
    await page.goto(origin + "/console");
    await inspect("entry");
    await page.fill("#resource", "project/prj-test");
    await page.getByRole("button", {name: "Открыть"}).click();
    await page.waitForURL("**/console/projects/prj-test");
    await page.waitForFunction(() => document.querySelector("#notice").textContent.includes("Войдите"));
    await page.getByRole("button", {name: "Войти через Kaname"}).click();
    await page.getByText("Слишком много попыток входа. Повторите через 60 с.", {exact: true}).waitFor();
    await page.getByRole("button", {name: "Войти через Kaname"}).click();
    await link("notes").waitFor();
    assert.equal(await page.getByText("Регистрация", {exact: true}).count(), 0);
    await inspect("apps");
    await page.locator("#next").click();
    await page.getByText("Ссылка на страницу устарела. Показываем начало списка.", {exact: true}).waitFor();
    await link("notes").waitFor();
    assert.equal(await page.locator("#previous").isDisabled(), true);
    await page.locator("#next").click();
    await link("ledger").waitFor();
    await page.locator("#previous").click();
    await link("notes").click();
    await link("staging").waitFor();
    await inspect("envs");
    await link("staging").click();
    await link("№7").waitFor();
    await inspect("history");
    const section = label => page.locator("#sections").getByRole("link", {name: label, exact: true}).click();
    const exact = text => page.getByText(text, {exact: true}).waitFor();
    await section("События");
    await exact("ReportStatus");
    const eventHeading = page.locator("#results summary").first();
    await eventHeading.press("Space");
    await exact("Пользователь");
    const oldHeading = await eventHeading.elementHandle();
    await page.clock.fastForward(31000);
    await page.waitForFunction(el => !el.isConnected, oldHeading);
    await oldHeading.dispose();
    assert.ok(await eventHeading.evaluate(el => el === document.activeElement && el.parentElement.open));
    await page.keyboard.press("Space");
    assert.ok(await eventHeading.evaluate(el => !el.parentElement.open));
    await page.keyboard.press("Space");
    await exact("Пользователь");
    await inspect("events");
    await page.locator("#next").click();
    await exact("ReplaceSpec");
    await page.locator("#previous").click();
    await exact("ReportStatus");

    await section("Журналы");
    await exact("diagnostic-application-log <diagnostic-log-text>");
    assert.equal(await page.locator("#results diagnostic-log-text").count(), 0);
    await inspect("application-logs");
    await section("Сборка");
    await exact("diagnostic-build-log");
    await inspect("build-logs");
    await section("Входящие запросы");
    await exact("GET 502");
    await inspect("ingress");
    await section("Ресурсы");
    await exact("diagnostic-web");
    await exact("0 мCPU");
    await exact("0 Б/с");
    await inspect("resources");

    await section("HTTP");
    await exact("Покрытие частичное. Пропуски не считаются нулями.");
    await page.locator("#results summary").click();
    await page.locator(".measurements").getByText("0 запр./с", {exact: true}).first().waitFor();
    await inspect("requests");
    await section("Ошибки 5xx");
    await exact("Подтверждено покрытие всего интервала.");
    await inspect("http-5xx");

    await section("PostgreSQL");
    await link("primary").waitFor();
    await inspect("databases");
    await link("primary").click();
    await exact("PostgreSQLReady");
    await exact("PostgreSQL готова");
    await inspect("database-status");

    // Hold the next real read in flight beyond the verified observation's
    // lifetime. The page must drop Ready without waiting for a reply.
    const statusURL = origin + "/console/environments/ien-00000000000000001/databases/primary/status/catalog";
    let releaseStatus;
    const held = new Promise(resolve => { releaseStatus = resolve; });
    await page.route(statusURL, async route => {
        await held;
        await route.continue();
    }, {times: 1});
    try {
        const pending = page.waitForRequest(statusURL);
        await page.clock.fastForward(30000);
        await pending;
        assert.equal(await page.locator("#results").isHidden(), true);
        assert.equal(await page.locator("#results").textContent(), "");
        assert.equal(await page.locator("#notice").getAttribute("data-state"), null);
    } finally {
        releaseStatus();
    }
    await exact("PostgreSQLReady");
    await section("Метрики");
    await page.getByRole("heading", {name: "Размер базы"}).waitFor();
    assert.equal(await page.locator("#signal option").count(), 7);
    await page.locator("#signal").selectOption("cnpg_pg_stat_database_deadlocks");
    await page.getByRole("heading", {name: "Взаимные блокировки"}).waitFor();
    await page.locator("#refresh").click();
    await page.getByRole("heading", {name: "Взаимные блокировки"}).waitFor();
    await inspect("database-metrics");
    await section("Журнал");
    await exact("diagnostic-database-log");
    await inspect("database-logs");
    await section("История");
    await link("№7").click();
    await page.getByText("BINDING_NOT_AVAILABLE", {exact: true}).waitFor();
    await inspect("status");
    await link("История ревизий").click();
    await link("№7").waitFor();
    await link("Обзор").click();
    await page.fill("#resource", "env/ien-00000000000000001");
    await page.keyboard.press("Enter");
    await link("№7").waitFor();
    unorderedHistory = true;
    await page.locator("#refresh").click();
    await link("№9007199254740993").waitFor();
    await page.locator("#next").click();
    await page.getByText("Нарушен порядок страниц. Обновите список.", {exact: true}).waitFor();
    assert.equal(await page.locator("#results").isHidden(), true);
    unorderedHistory = false;
    await page.locator("#refresh").click();
    await link("№7").waitFor();
    assert.equal(expectedFailures.size, 0);
    assert.equal(logins, 1);
    assert.ok(catalogs >= 21);
    assert.equal(screens.size, 16);
    assert.deepEqual(errors, []);
    console.log(name + " passed, " + screens.size + " screens, " + catalogs + " catalog reads, one login");
    await context.close();
}

async function run() {
    const browser = await chromium.launch({args: ["--ignore-certificate-errors-spki-list=" + pin]});
    try {
        await check(browser, "desktop", 1240, 820);
        await check(browser, "phone", 360, 780);
    } finally {
        await browser.close();
    }
}

run().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
