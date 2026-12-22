// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

(() => {
    "use strict";
    const byId = id => document.getElementById(id);
    const {view: proof, scope, embedded} = document.querySelector("main[data-view]").dataset;
    const revision = scope === "revisions";
    const path = location.pathname.split("/");
    const id = path[revision ? 2 : 3];
    const environment = embedded === "true" && (revision || path[2] === "environments");
    const diagnostics = environment && !revision && scope !== "environments";
    const orderStatus = scope === "database-status" && path.length > 5;
    const notice = byId("notice");
    const results = byId("results");
    const parent = byId("parent");
    const crumbs = byId("crumbs");
    const refresh = byId("refresh");
    const pager = byId("pager");
    const signIn = byId("signin");
    const button = signIn.querySelector("button");
    const waiting = revision ? "Проверяем состояние ревизии…" : diagnostics ? "Загружаем данные…" : "Загружаем список…";
    const unavailable = "Сервис временно недоступен. Повторите запрос позже.";
    const signedOut = "Войдите через Kaname, чтобы увидеть данные.";
    const pages = [{token: "", before: null}];
    let next = null;
    let generation = 0;
    let pageVersion = 0;
    let request;
    let nextPoll;
    let expiry;
    let retries = 0;
    let signingIn = false;

    function node(tag, text) {
        const element = document.createElement(tag);
        if (text !== undefined) element.textContent = text;
        return element;
    }
    function link(text, path) {
        const element = node("a", text);
        element.href = path;
        return element;
    }
    const dates = new Intl.DateTimeFormat("ru", {dateStyle: "medium", timeStyle: "medium"});
    function time(value) {
        const stamp = node("time", dates.format(new Date(value)));
        stamp.dateTime = value;
        stamp.title = value;
        return stamp;
    }

    const detail = environment ? environmentDetails({
        path, scope, id, node, link, time, results, parent, notice, sections: byId("sections"),
    }) : null;

    function clear(message) {
        clearTimeout(expiry);
        results.replaceChildren();
        if (embedded === "true") crumbs.replaceChildren(link("Обзор", "/console"));
        results.hidden = pager.hidden = true;
        if (parent) {
            parent.replaceChildren();
            parent.hidden = true;
        }
        next = null;
        if (detail) detail.sections.hidden = document.hidden || signingIn || !proof;
        delete notice.dataset.state;
        notice.textContent = message;
    }
    function stop(message) {
        generation++;
        request?.abort();
        clearTimeout(nextPoll);
        clear(message);
    }
    function start() {
        stop(!scope ? "" : signingIn || !proof ? signedOut : waiting);
        if (scope && !document.hidden && !signingIn && proof) {
            retries = 0;
            void read(generation);
        }
    }
    function reset(message) {
        pages.splice(1);
        stop(message);
    }

    function catalog(view) {
        const history = scope === "environments";
        const project = scope === "projects";
        const heading = project ? "Приложение" : history ? "Ревизия" : "Окружение";
        if (!project && view.projectId) crumbs.append(link("Приложения", "/console/projects/" + view.projectId));
        const labels = {projects: "Проект", applications: "Приложение", environments: "Окружение"};
        parent.append(labels[scope] + " ", node("code", id));
        if (view.accountId) parent.append(" · Аккаунт ", node("code", view.accountId));
        parent.hidden = false;
        if (view.items.length) {
            const table = node("table");
            const head = table.createTHead().insertRow();
            for (const label of [heading, "Создано", ""]) {
                const cell = node("th", label);
                cell.scope = "col";
                head.append(cell);
            }
            const body = table.createTBody();
            for (const row of view.items) {
                const tr = body.insertRow();
                const target = history ? "/environments/" + id + "/revisions/" + row.id
                    : "/console/" + (project ? "applications/" : "environments/") + row.id;
                const title = link(history ? "№" + row.id : row.name, target);
                const first = tr.insertCell();
                first.append(title);
                if (!history) first.append(node("code", row.id));
                tr.insertCell().append(time(row.createdAt));
                const arrow = tr.insertCell();
                arrow.setAttribute("aria-hidden", "true");
                arrow.textContent = "→";
            }
            results.append(table);
        } else {
            results.append(node("p", "На этой странице нет доступных записей."));
        }
        pagination(view);
    }

    function pagination(view) {
        next = view.next ? {token: view.next, before: scope === "environments" ? view.items.at(-1).id : null} : null;
        byId("previous").disabled = pages.length === 1;
        byId("next").disabled = !next;
        byId("number").textContent = "Страница " + pages.length;
        pager.hidden = !next && pages.length === 1;
    }

    function validPage(view) {
        if (view.next && pages.some(page => page.token === view.next)) return false;
        if (scope !== "environments") return true;
        const {before} = pages.at(-1);
        if (!view.items.length) return !before && !view.next;
        if (before && BigInt(view.items[0].id) >= BigInt(before)) return false;
        return !view.next || view.items.at(-1).id !== "1";
    }

    function display(view, started) {
        const active = document.activeElement;
        const focus = active?.getAttribute("href");
        const activeSignal = active?.id === "signal";
        const detailKey = entry => entry.dataset.event || "samples";
        const activeSummary = active?.tagName === "SUMMARY" ? detailKey(active.parentElement) : null;
        const opened = new Set([...results.querySelectorAll("details[open]")].map(detailKey));
        clear("");
        const bounded = (revision && view.result === "ready") || (orderStatus && view.phase !== "Unknown");
        const until = started + (revision ? view.freshForMs : view.freshForMillis);
        if (bounded && !(performance.now() < until)) return clear(waiting);
        if (revision) {
            revisionReport(view, {results, crumbs, node, link, time, notice});
        } else if (diagnostics) {
            detail.render(view);
            if (scope === "events") pagination(view);
        } else {
            catalog(view);
        }
        if (bounded) {
            if (!(performance.now() < until)) return clear(waiting);
            expiry = setTimeout(() => clear(waiting), Math.max(0, Math.floor(until - performance.now())));
        }
        results.hidden = false;
        if (opened.size || activeSummary) {
            for (const entry of results.querySelectorAll("details")) {
                const key = detailKey(entry);
                if (opened.has(key)) entry.open = true;
                if (key === activeSummary && document.activeElement === document.body) {
                    entry.querySelector("summary").focus({preventScroll: true});
                }
            }
        }
        if (activeSignal) byId("signal")?.focus({preventScroll: true});
        if (focus && document.activeElement === document.body) {
            [...document.links].find(a => a.getAttribute("href") === focus)?.focus({preventScroll: true});
        }
    }

    function retry(version, retryAfter) {
        clear(unavailable);
        if (retries < 5) {
            const delay = Math.min(30000, 2000 * 2 ** retries++ * (1 + Math.random() / 4));
            nextPoll = setTimeout(() => void read(version), Math.max(delay, retryAfter || 0));
        }
    }

    async function read(version, restarted = false) {
        if (version !== generation) return;
        request = new AbortController();
        const started = performance.now();
        const headers = {"X-Iori-Revision-View": proof};
        if (!revision && pages.length > 1) headers["X-Iori-Page-Token"] = pages.at(-1).token;
        try {
            const response = await fetch(location.pathname + (revision ? "/status" : "/catalog"), {
                credentials: "same-origin", cache: "no-store", redirect: "error", headers,
                signal: AbortSignal.any([request.signal, AbortSignal.timeout(20000)]),
            });
            if (version !== generation) return;
            if (response.status === 401) return changeSession();
            if (response.status === 403 || response.status === 404) return reset("Ресурс недоступен. Проверьте идентификатор и права.");
            if (response.status === 400 && !revision && pages.length > 1) {
                pages.splice(1);
                clear(waiting);
                return read(version, true);
            }
            if (!response.ok) return retry(version, Number(response.headers.get("Retry-After")) * 1000);
            const view = await response.json();
            if (version !== generation) return;
            if (!revision && !validPage(view)) return reset("Нарушен порядок страниц. Обновите список.");
            display(view, started);
            if (restarted) notice.textContent = "Ссылка на страницу устарела. Показываем начало списка.";
            retries = 0;
            nextPoll = setTimeout(() => void read(version), revision ? 2000 : orderStatus ? 5000 : 30000);
        } catch {
            if (version === generation) retry(version, 0);
        }
    }

    if (!scope) {
        const kind = byId("kind");
        const resource = byId("resource");
        const types = {
            projects: ["ID проекта", /^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$/],
            applications: ["iap-…", /^iap-[0-9a-hjkmnp-tv-z]{17}$/],
            environments: ["ien-…", /^ien-[0-9a-hjkmnp-tv-z]{17}$/],
        };
        kind.addEventListener("change", () => {
            resource.placeholder = types[kind.value][0];
            resource.setCustomValidity("");
            resource.focus();
        });
        resource.addEventListener("input", () => resource.setCustomValidity(""));
        byId("open").addEventListener("submit", event => {
            event.preventDefault();
            const value = resource.value.trim();
            const name = {project: "projects", app: "applications", env: "environments"};
            const match = /^(project|app|env)\/(.+)$/.exec(value);
            const key = match ? name[match[1]] : kind.value;
            const target = match ? match[2] : value;
            if (!types[key][1].test(target)) {
                resource.setCustomValidity("Проверьте тип ресурса и его идентификатор.");
                return resource.reportValidity();
            }
            location.assign("/console/" + key + "/" + target);
        });
    } else {
        refresh.hidden = !proof;
        refresh.addEventListener("click", () => { pages.splice(1); start(); });
        byId("previous").addEventListener("click", () => {
            if (pages.length > 1) { pages.pop(); start(); }
        });
        byId("next").addEventListener("click", () => {
            if (next) { pages.push(next); start(); }
        });
    }

    const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("iori-revision-session") : null;
    function changeSession() {
        signingIn = true;
        reset(signedOut);
        button.textContent = "Войти через Kaname";
        if (refresh) refresh.hidden = true;
        if (!scope) byId("resource").value = "";
    }
    channel?.addEventListener("message", changeSession);
    signIn.addEventListener("submit", async event => {
        event.preventDefault();
        if (button.disabled) return;
        button.disabled = true;
        changeSession();
        const version = pageVersion;
        channel?.postMessage("sign-in");
        notice.textContent = "Открываем Kaname…";
        try {
            // A same-origin CORS POST supplies Origin despite no-referrer.
            const response = await fetch(location.pathname, {
                method: "POST", mode: "cors", credentials: "same-origin", cache: "no-store",
                redirect: "error", signal: AbortSignal.timeout(20000),
            });
            if (version !== pageVersion) return;
            if (response.status === 429) {
                const seconds = Number(response.headers.get("Retry-After"));
                return clear(Number.isSafeInteger(seconds) && seconds > 0
                    ? "Слишком много попыток входа. Повторите через " + seconds + " с."
                    : "Слишком много попыток входа. Повторите позже.");
            }
            if (!response.ok) throw new Error("sign-in rejected");
            const {authorizationUrl} = await response.json();
            const target = new URL(authorizationUrl);
            if (target.protocol !== "https:") throw new Error("invalid authorization URL");
            if (version === pageVersion) location.assign(target.href);
        } catch {
            if (version === pageVersion) clear("Войти не удалось. Повторите попытку.");
        } finally {
            button.disabled = false;
        }
    });
    document.addEventListener("visibilitychange", start);
    window.addEventListener("pagehide", () => {
        pageVersion++;
        reset(waiting);
    });
    window.addEventListener("pageshow", event => { if (event.persisted) start(); });
    window.addEventListener("offline", () => stop(unavailable));
    window.addEventListener("online", start);
    start();
})();
