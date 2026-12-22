# Iori

Iori — API управления приложениями и их окружениями. Kaname управляет идентичностями и правами. Vault хранит значения конфигов и секретов. Отдельный контроллер читает декларации Iori, применяет их в Kubernetes и возвращает наблюдения.

## Проверка установки на Kind · v83

[Исходный коммит `ade9b18b`](https://github.com/PRO-Robotech/iori/commit/ade9b18ba6bdf662479ce79645dbd4b4fced5768) · [11 чартов с values](deploy/platform/helm/) · [Порядок и зависимости](deploy/platform/installations.json) · [Точные параметры и команды](docs/deployment/openbao-kind-v83.md)

Ветка содержит сборку разработки. CI сверяет чарты и инструкцию с повторной сборкой исходного коммита перед отправкой восьми образов в Docker Hub. Для установки нужны файлы узла, полный комплект компонентов и внешний реестр из инструкции. Чистая приёмка Kind и подписание production v1 остаются открытыми.

SHA-256 архива компонентов Linux amd64 равен `e3ec4a0bfda20fbe8278ffea475276a952fd7e259037a4cd4147a2738b2ed7a4`. SHA-256 архива из 18 документов SPDX при локальной сборке равен `dc164d752663c3fac1cff612cbdefb132117fe8f8794bbad4eab6b9b5e259ea6`.

| Задача | Документ |
|---|---|
| Выложить приложение, проверить работу и выполнить откат | [Инструкция по деплою](docs/deployment/README.md) |
| Понять путь от декларации до запущенной ревизии | [Жизненный цикл выкладки (DLC)](docs/deployment/lifecycle.md) |
| Сверить команды CLI, вызовы API и обработку ошибок | [Контракт CLI](docs/deployment/cli.md) · [Восстановление регистрации App и Env](docs/product/production/api-contract.md#восстановление-нативной-регистрации) |
| Собрать контракт и подготовить установку платформы | [Развёртывание платформы](docs/deployment/platform.md) |
| Сверить точные методы и формы данных | [Production v1](docs/product/production/README.md) |
| Понять, как Iori подтверждает выкладку и допуск образа | [Проверяемая выкладка](docs/product/production/release-design.md) |
| Проверить готовность к написанию кода и выпуску | [Готовность Iori](docs/product/production/readiness.md) |
| Запустить реализацию по согласованному контракту | [Действующая цель production v1](docs/prompts/production-v1-goal.md) |

Первый исполняемый срез проводит `Get → ValidateSpec → ReplaceSpec → Get` через HTTPS и PostgreSQL. CLI работает с файловым удостоверением Kaname. Для выкладки нужны установленные API Iori, Kaname, Vault и внешний контроллер. [Локальная проверка DL01](docs/deployment/platform.md#локальная-проверка-dl01) · [Сборка и настройка CLI](docs/deployment/cli.md#локальная-сборка-и-профиль-оператора)
