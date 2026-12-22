// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

"use strict";

// All selections are canonical pages. Each page obtains its own session proof.
// No log lines, IDs from results or API tokens are stored between pages.
function environmentDetails({path, scope, id, node, link, time, results, parent, notice, sections}) {
    const base = "/console/environments/" + id;
    const db = path[4] === "databases" ? path[5] : "";
    const requests = path[5] === "request-rate";
    const tabs = [
        ["История", "", ["environments", "revisions"]],
        ["События", "events", ["events"]],
        ["Журналы", "logs/application", ["application-logs", "build-logs", "ingress-logs"]],
        ["Ресурсы", "resources", ["resources"]],
        ["HTTP", "metrics/request-rate", ["metrics"]],
        ["PostgreSQL", "databases", ["database-status", "database-metrics", "database-logs"]],
    ];
    function nav(items) {
        const group = node("div");
        for (const [label, suffix, scopes] of items) {
            const target = base + (suffix ? "/" + suffix : "");
            const a = link(label, target);
            if (target === location.pathname) a.setAttribute("aria-current", "page");
            else if (scopes?.includes(scope)) a.setAttribute("aria-current", "location");
            group.append(a);
        }
        sections.append(group);
    }
    nav(tabs);
    if (tabs[2][2].includes(scope)) {
        nav([["Приложение", "logs/application"], ["Сборка", "logs/build"], ["Входящие запросы", "logs/ingress"]]);
    } else if (scope === "metrics") {
        nav([["Все запросы", "metrics/request-rate"], ["Ошибки 5xx", "metrics/http-5xx-rate"]]);
    } else if (db) {
        const order = "databases/" + db + "/";
        nav([["Все базы", "databases"], ["Состояние", order + "status"],
            ["Метрики", order + "metrics"], ["Журнал", order + "logs"]]);
    }

    const number = new Intl.NumberFormat("ru", {maximumSignificantDigits: 5});
    const integer = new Intl.NumberFormat("ru");
    function bytes(value) {
        const n = BigInt(value);
        if (n < 1024n) return n + " Б";
        const units = ["КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"];
        let unit = 0;
        let size = Number(n) / 1024;
        while (size >= 1024 && unit + 1 < units.length) { size /= 1024; unit++; }
        const label = node("span", number.format(size) + " " + units[unit]);
        label.title = integer.format(n) + " Б";
        return label;
    }
    function fields(rows) {
        const list = node("dl");
        for (const [key, value] of rows) {
            if (value === undefined || value === null || value === "") continue;
            const item = node("dd");
            item.append(value);
            list.append(node("dt", key), item);
        }
        return list;
    }
    function card(title) {
        const block = node("article");
        block.append(node("h2", title));
        results.append(block);
        return block;
    }
    function stamp(seconds) {
        return time(new Date(seconds * 1000).toISOString());
    }
    function revisionLink(revision) {
        return link("№" + revision, "/environments/" + id + "/revisions/" + revision);
    }
    function windowNote(start, end) {
        const note = node("p");
        note.className = "period";
        note.append("За 15 минут · ", start, " — ", end);
        results.append(note);
    }
    function events(view) {
        if (!view.items.length) return results.append(node("p", "Нет событий на этой странице."));
        const list = node("div");
        list.className = "entries";
        for (const item of view.items) {
            const entry = node("details");
            entry.dataset.event = item.eventId;
            const summary = node("summary");
            summary.append(time(item.eventAt), node("strong", item.action), node("span", item.outcome));
            entry.append(summary, fields([
                ["Пользователь", item.subjectId], ["Клиент", item.clientId],
                ["Ревизия", item.revision && revisionLink(item.revision)], ["Поколение", item.assignmentGeneration],
                ["Запрос", item.requestId], ["Операция", item.operationId], ["Событие", item.eventId],
            ]));
            list.append(entry);
        }
        results.append(list);
    }
    function logs(view) {
        windowNote(time(view.start), time(view.end));
        if (!view.events.length) return results.append(node("p", "За этот период нет записей."));
        const count = view.limitReached
            ? "Достигнут лимит в " + view.limit + " записей. Часть журнала может не попасть в ответ."
            : "Записей за период — " + view.events.length;
        const total = node("p", count);
        total.className = "count";
        results.append(total);
        const list = node("div");
        list.className = "entries logs";
        for (const row of view.events) {
            const entry = node("div");
            const meta = node("div");
            meta.className = "meta";
            meta.append(time(row.timestamp));
            entry.append(meta);
            if (scope === "ingress-logs") {
                const status = node("strong", row.method + " " + row.status);
                if (Number(row.status) >= 400) status.className = "warning";
                meta.append(status, node("span", row.durationMs + " мс"));
                const io = node("span");
                io.append("Принято ", bytes(row.bytesReceived), " · Отправлено ", bytes(row.bytesSent));
                entry.append(io);
            } else {
                const stream = node("span", row.stream);
                if (row.stream === "stderr") stream.className = "warning";
                meta.append(node("code", row.podName + " / " + row.container), stream);
                entry.append(node("pre", row.message));
            }
            list.append(entry);
        }
        results.append(list);
    }

    function usageReason(status) {
        return ({
            unassigned: "Нет назначения", awaiting_ownership: "Проверяем принадлежность",
            ownership_changed: "Изменился владелец", samples_missing: "Замеров нет",
            source_unavailable: "Источник недоступен", source_not_configured: "Источник не настроен",
            suspended: "Остановлено", unsupported_kind: "Недоступно для этого типа",
            not_reported: "Нет данных",
        })[status] || "Нет данных";
    }
    function rate(io, field) {
        return io?.status === "available" && io[field] != null
            ? number.format(io[field]) + " Б/с" : usageReason(io?.status);
    }
    function resources(view) {
        const line = node("p");
        line.className = "period";
        line.append("На момент ", time(view.evaluatedAt));
        if (view.revision !== "0") line.append(" · Ревизия ", revisionLink(view.revision));
        results.append(line);
        if (!view.components.length) return results.append(node("p", "В окружении пока нет назначенных компонентов."));
        const cards = node("div");
        cards.className = "resource-grid";
        for (const component of view.components) {
            const block = node("article");
            const usage = component.usage;
            block.append(node("h2", component.componentId),
                node("p", component.kind + " · " + component.state));
            if (!usage) {
                block.append(node("p", usageReason(component.usageStatus)));
            } else {
                block.append(fields([
                    ["CPU", number.format(usage.cpuMillicores) + " мCPU"],
                    ["Память", bytes(usage.memoryWorkingSetBytes)],
                    ["Pod", String(usage.podCount)],
                    ["Сеть · приём", rate(component.networkUsage, "receiveBytesPerSecond")],
                    ["Сеть · передача", rate(component.networkUsage, "transmitBytesPerSecond")],
                    ["Диск · чтение", rate(component.blockIoUsage, "readBytesPerSecond")],
                    ["Диск · запись", rate(component.blockIoUsage, "writeBytesPerSecond")],
                    ["Начало замеров", time(usage.sampledFrom)], ["Конец замеров", time(usage.sampledThrough)],
                ]));
            }
            cards.append(block);
        }
        results.append(cards);
    }

    // Plot the measurements themselves. A missing sample is never a zero,
    // and a line joining two distant observations would hide the gap.
    function plot(container, points, start, end, unit, title) {
        if (!points.length) return container.append(node("p", "За этот период нет измерений."));
        const high = points.reduce((max, point) => Math.max(max, point.value), 0);
        const latest = points.at(-1);
        const reading = node("p");
        reading.className = "reading";
        reading.append(node("strong", number.format(latest.value) + " " + unit),
            " · Последний замер ", stamp(latest.at));
        container.append(reading);
        const svg = (tag, attributes) => {
            const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
            for (const [name, value] of Object.entries(attributes)) el.setAttribute(name, String(value));
            return el;
        };
        const chart = svg("svg", {viewBox: "0 0 740 128", role: "img",
            "aria-label": title + ". Измерений — " + points.length + ". Максимум — " + number.format(high) + " " + unit});
        for (const y of [8, 64, 120]) chart.append(svg("line", {x1: 8, x2: 732, y1: y, y2: y, class: "grid"}));
        const radius = points.length < 90 ? 4 : 2;
        for (const {at, value} of points) {
            const x = 8 + 724 * ((at - start) / (end - start));
            const y = 120 - (high ? 112 * (value / high) : 0);
            const point = svg("circle", {cx: x, cy: y, r: radius});
            const hint = svg("title", {});
            hint.textContent = new Date(at * 1000).toLocaleString("ru") + " · " + value + " " + unit;
            point.append(hint);
            chart.append(point);
        }
        const bounds = node("div");
        bounds.className = "bounds";
        bounds.append(stamp(start), node("span", "Максимум " + number.format(high) + " " + unit), stamp(end));
        const entries = node("details");
        entries.className = "measurements";
        entries.append(node("summary", "Все измерения · " + points.length));
        entries.addEventListener("toggle", () => {
            if (!entries.open || entries.childElementCount > 1) return;
            const list = node("div");
            for (const {at, value} of points.slice().reverse()) {
                const row = node("div");
                row.append(stamp(at), node("code", value + " " + unit));
                list.append(row);
            }
            entries.append(list);
        });
        container.append(chart, bounds, entries);
    }
    function http(view) {
        const title = requests ? "Запросы в секунду" : "Ответы 5xx в секунду";
        windowNote(stamp(view.start), stamp(view.end));
        const block = card(title);
        block.append(node("p", ({
            complete: "Подтверждено покрытие всего интервала.",
            partial: "Покрытие частичное. Пропуски не считаются нулями.",
            unknown: "Источник не подтвердил полноту данных.",
        })[view.coverageStatus]));
        plot(block, view.samples.map(row => ({at: row.timestamp, value: row.value})),
            view.start, view.end, "запр./с", title);
    }
    const dbMetrics = {
        cnpg_pg_database_size_bytes: "Размер базы",
        cnpg_pg_stat_database_xact_commit: "Завершённые транзакции",
        cnpg_pg_stat_database_xact_rollback: "Откаты транзакций",
        cnpg_pg_stat_database_blks_hit: "Попадания в кеш",
        cnpg_pg_stat_database_blks_read: "Прочитанные блоки",
        cnpg_pg_stat_database_temp_bytes: "Запись во временные файлы",
        cnpg_pg_stat_database_deadlocks: "Взаимные блокировки",
    };
    const dbUnits = {bytes: "Б", transactions: "транз.", blocks: "блоков", deadlocks: "блокировок"};
    let chosen = "";
    function databaseMetrics(view) {
        windowNote(stamp(view.start), stamp(view.end));
        const rev = node("p");
        rev.className = "period";
        rev.append("Ревизия ", revisionLink(view.revision));
        results.append(rev);
        const label = node("label", "Показатель PostgreSQL");
        label.htmlFor = "signal";
        const select = node("select");
        select.id = "signal";
        for (const row of view.series) {
            const option = node("option", dbMetrics[row.metric]);
            option.value = row.metric;
            option.selected = row.metric === chosen;
            select.append(option);
        }
        const block = node("article");
        function draw() {
            chosen = select.value;
            const row = view.series.find(row => row.metric === chosen);
            block.replaceChildren(node("h2", dbMetrics[chosen]));
            if (chosen !== "cnpg_pg_database_size_bytes") {
                block.append(node("p", "Значения накопительного счётчика по данным PostgreSQL."));
            }
            plot(block, row.samples.map(sample => ({at: sample.timestampMillis / 1000, value: sample.value})),
                view.start, view.end, dbUnits[row.unit], dbMetrics[chosen]);
        }
        select.addEventListener("change", draw);
        results.append(label, select, block);
        draw();
    }
    function databases(view) {
        if (!db) {
            if (!view.orders.length) return results.append(node("p", "В этом окружении пока нет заказов PostgreSQL."));
            const list = node("div");
            list.className = "entries";
            for (const order of view.orders) {
                const row = node("div");
                row.className = "database";
                row.append(link(order.requestId, base + "/databases/" + order.requestId + "/status"),
                    node("code", order.class));
                list.append(row);
            }
            return results.append(list);
        }
        const phase = {Unknown: "Состояние неизвестно", Pending: "Подготовка", Failed: "Ошибка", Ready: "PostgreSQL готова"};
        const next = {
            ContactOperator: "Передайте оператору код причины и ID окружения.",
            RetryStatus: "Обновите состояние через несколько секунд.",
            CheckAssignment: "Проверьте назначение контроллера окружению.",
            Wait: "Дождитесь следующего наблюдения контроллера.",
            VerifyApplicationAccess: "Проверьте подключение из приложения.",
        };
        notice.dataset.state = view.phase === "Ready" ? "ready" : view.phase === "Failed" ? "attempt_failed" : "waiting";
        notice.textContent = phase[view.phase];
        results.append(fields([
            ["Заказ", view.requestId], ["Класс", view.class], ["Ревизия", revisionLink(view.revision)],
            ["Код причины", node("code", view.reason)], ["Что делать", next[view.nextAction]],
            ["Проверено", time(view.evaluatedAt)], ["Наблюдение", view.observedAt && time(view.observedAt)],
        ]));
    }
    function render(view) {
        parent.append("Окружение ", node("code", id));
        if (db) parent.append(" · База ", node("code", db));
        parent.hidden = false;
        switch (scope) {
        case "events": return events(view);
        case "application-logs": case "build-logs": case "database-logs": case "ingress-logs": return logs(view);
        case "resources": return resources(view);
        case "metrics": return http(view);
        case "database-metrics": return databaseMetrics(view);
        case "database-status": return databases(view);
        default: throw new Error("unknown diagnostic view");
        }
    }
    return {sections, render};
}
