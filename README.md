# Iori

Iori — API управления приложениями и их окружениями. Kaname управляет идентичностями и правами. Vault хранит значения конфигов и секретов. Отдельный контроллер читает декларации Iori, применяет их в Kubernetes и возвращает наблюдения.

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
