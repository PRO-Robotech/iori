// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

(() => {
    "use strict";

    const page = document.querySelector("main[data-view]");
    const proof = page.dataset.view;

    const notice = document.getElementById("notice");
    const details = document.getElementById("revision-details");
    const diagnostics = document.getElementById("revision-diagnostics");
    const waiting = "Waiting for a fresh revision status…";
    const unavailable = "Revision status is temporarily unavailable.";
    const signIn = "Sign in to read this revision.";
    const signInUnavailable = "Sign-in is temporarily unavailable. Try again.";
    const pollInterval = 2000;
    const path = location.pathname + "/status";
    let generation = 0;
    let pageVersion = 0;
    let request;
    let nextPoll;
    let readyExpiry;
    let retries = 0;
    let signingIn = false;

    function clear(message) {
        clearTimeout(readyExpiry);
        details.replaceChildren();
        diagnostics.replaceChildren();
        details.hidden = diagnostics.hidden = true;
        notice.textContent = message;
    }

    function stop(message) {
        generation++;
        request?.abort();
        clearTimeout(nextPoll);
        clear(message);
    }

    function start() {
        stop(signingIn || !proof ? signIn : waiting);
        if (!document.hidden && !signingIn && proof) {
            retries = 0;
            void read(generation);
        }
    }

    function display(view, started) {
        clear(waiting);
        const ready = view.result === "ready";
        const readyUntil = started + view.freshForMs;
        if (ready && !(performance.now() < readyUntil)) return;

        const [account, project, application, environment] = view.address;
        for (const [label, value] of [
            ["Account", account], ["Project", project], ["Application", application], ["Environment", environment],
            ["Revision", view.revision], ["Desired revision", view.desiredRevision], ["Generation", view.generation],
            ["Evaluated at", view.evaluatedAt], ["State", view.state], ["Result", view.result],
        ]) {
            const term = document.createElement("dt");
            const description = document.createElement("dd");
            term.textContent = label;
            description.textContent = value;
            details.append(term, description);
        }
        for (const diagnostic of view.diagnostics ?? []) {
            const item = document.createElement("li");
            item.textContent = [diagnostic.code, diagnostic.component, diagnostic.stage, diagnostic.source,
                diagnostic.bindingKind, diagnostic.bindingSlot, diagnostic.nextAction].filter(Boolean).join(" · ");
            diagnostics.append(item);
        }
        if (ready && !(performance.now() < readyUntil)) return clear(waiting);
        diagnostics.hidden = diagnostics.childElementCount === 0;
        details.hidden = false;
        notice.textContent = `Revision ${view.revision}: ${view.state.replaceAll("_", " ")}.`;
        if (ready) {
            readyExpiry = setTimeout(() => clear(waiting), Math.max(0, Math.floor(readyUntil - performance.now())));
        }
    }

    function retry(version, retryAfter) {
        clear(unavailable);
        if (retries < 5) {
            const base = pollInterval * 2 ** retries++;
            const delay = Math.min(30000, base * (1 + Math.random() / 4));
            nextPoll = setTimeout(() => void read(version), Math.max(delay, retryAfter));
        }
    }

    async function read(version) {
        if (version !== generation) return;
        request = new AbortController();
        const started = performance.now();
        try {
            const response = await fetch(path, {
                credentials: "same-origin", cache: "no-store", redirect: "error",
                headers: {"X-Iori-Revision-View": proof},
                signal: AbortSignal.any([request.signal, AbortSignal.timeout(20000)]),
            });
            if (version !== generation) return;
            if (response.status === 401) return clear(signIn);
            if (response.status === 403 || response.status === 404) return clear("Revision status is unavailable to this account.");
            if (!response.ok) return retry(version, Number(response.headers.get("Retry-After")) * 1000);
            const view = await response.json();
            if (version !== generation) return;
            retries = 0;
            display(view, started);
            nextPoll = setTimeout(() => void read(version), pollInterval);
        } catch {
            if (version === generation) retry(version, 0);
        }
    }

    const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("iori-revision-session") : null;
    function changeSession() {
        signingIn = true;
        stop(signIn);
    }

    channel?.addEventListener("message", changeSession);
    const form = page.querySelector("form");
    const button = form.querySelector("button");
    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (button.disabled) return;
        button.disabled = true;
        changeSession();
        const version = pageVersion;
        channel?.postMessage("sign-in");
        notice.textContent = "Opening Kaname sign-in…";
        try {
            // A same-origin CORS-mode POST supplies Origin despite no-referrer.
            // Navigate separately so the form never redirects to another origin.
            const response = await fetch(location.pathname, {
                method: "POST", mode: "cors", credentials: "same-origin",
                cache: "no-store", redirect: "error", signal: AbortSignal.timeout(20000),
            });
            if (!response.ok) throw new Error("sign-in rejected");
            const { authorizationUrl } = await response.json();
            const target = new URL(authorizationUrl);
            if (target.protocol !== "https:") throw new Error("invalid authorization URL");
            if (version === pageVersion) location.assign(target.href);
        } catch {
            if (version === pageVersion) clear(signInUnavailable);
        } finally {
            button.disabled = false;
        }
    });
    document.addEventListener("visibilitychange", start);
    window.addEventListener("pagehide", () => {
        pageVersion++;
        stop(waiting);
    });
    window.addEventListener("pageshow", (event) => { if (event.persisted) start(); });
    window.addEventListener("offline", () => stop(unavailable));
    window.addEventListener("online", start);
    start();
})();
