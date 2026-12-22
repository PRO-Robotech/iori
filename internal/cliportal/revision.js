// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

"use strict";

// Called only for a live, authorized view. Use text nodes even for diagnostics.
function revisionReport(view, elements) {
    const {results, crumbs, node, link, time, notice} = elements;
    const [account, project, application, environment] = view.address;
    const state = {
        ready: "Готово", partial: "Готово частично", suspended: "Приостановлено",
        unassigned: "Контроллер не назначен", handoff: "Смена контроллера",
        fence_plan_changed: "Изменился план переключения", waiting_first_report: "Ждём первый отчёт",
        first_report_overdue: "Первый отчёт задерживается", reconciling: "Применяем изменения",
        stale: "Данные устарели", needs_intervention: "Нужно вмешательство",
        superseded: "Ревизия заменена",
    }[view.state] || view.state.replaceAll("_", " ");
    if (!crumbs.hidden) crumbs.append(link("Приложения", "/console/projects/" + project),
        link("Окружения", "/console/applications/" + application),
        link("История ревизий", "/console/environments/" + environment));
    notice.textContent = "Ревизия №" + view.revision + " · " + state;
    notice.dataset.state = view.result;
    const details = node("dl");
    for (const [label, value] of [
        ["Аккаунт", account], ["Проект", project], ["Приложение", application],
        ["Окружение", environment], ["Целевая ревизия", "№" + view.desiredRevision],
        ["Поколение назначения", view.generation], ["Проверено", time(view.evaluatedAt)],
    ]) {
        const description = node("dd");
        description.append(value);
        details.append(node("dt", label), description);
    }
    results.append(details);
    const action = {
        contact_platform_operator: "Обратитесь к оператору платформы.",
        contact_dependency_owner: "Свяжитесь с владельцем зависимости.",
        fix_spec: "Проверьте и исправьте спецификацию окружения.",
    }[view.nextAction];
    if (action) results.append(node("p", action));
    if (view.desiredRevision !== view.revision && /^[1-9][0-9]{0,18}$/.test(view.desiredRevision)) {
        results.append(link("Открыть целевую ревизию №" + view.desiredRevision + " →",
            "/environments/" + environment + "/revisions/" + view.desiredRevision));
    }
    if (!view.diagnostics?.length) return;
    results.append(node("h2", "Диагностика"));
    const list = node("ul");
    for (const diagnostic of view.diagnostics) {
        const item = node("li");
        item.append(node("strong", diagnostic.code));
        const context = [diagnostic.component, diagnostic.stage, diagnostic.source,
            diagnostic.bindingKind, diagnostic.bindingSlot].filter(Boolean).join(" · ");
        if (context) item.append(node("p", context));
        if (diagnostic.nextAction) item.append(node("p", "Следующий шаг — " + diagnostic.nextAction));
        list.append(item);
    }
    results.append(list);
}
