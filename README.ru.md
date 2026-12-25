# Mini-Ops

[![CI](https://github.com/rg-onion/mini-ops/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/rg-onion/mini-ops/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rg-onion/mini-ops)](https://github.com/rg-onion/mini-ops/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[English](README.md) | Русский

Mini-Ops - веб-панель для тех, кто сам обслуживает свои Linux-серверы: она
показывает метрики, контейнеры Docker и логи, проверяет настройки безопасности и
TLS-сертификаты, которые ваши сервисы отдают на самом деле. Панель работает на
вашем сервере.

![Страница безопасности Mini-Ops: два открытых события и таблица из трёх TLS-адресов со сроком действия, именем и доверием](docs/images/security-page.png)

*Страница безопасности на демонстрационных данных: один сертификат истекает через
11 дней, другой не соответствует имени сервера.*

## Проверка TLS-сертификатов

Mini-Ops подключается к адресам из вашего списка (до 32) и проверяет, что отдаёт
каждый: срок действия, совпадение имени и доверие к цепочке.

- Пороги зависят от срока жизни сертификата. Для 90-дневного предупреждение
  появляется за 18 дней до окончания, критический статус - за 7 дней.
- Адрес, который не удалось проверить, получает статус «неизвестно», а не
  «исправен».
- Сообщение в Telegram приходит, когда проблема появилась, усилилась или
  устранена, а не при каждой проверке.
- Панель не ищет сертификаты на диске и не читает закрытые ключи.

По умолчанию проверка выключена. Настройка:
[docs/SECURITY.ru.md](docs/SECURITY.ru.md#мониторинг-tls-сертификатов).

## Изменения на сервере с пробным запуском и откатом

- `DEPLOY_DRY_RUN=1` проверяет конфигурацию и печатает план. Сборка не
  запускается, подключения к серверу нет.
- Перед заменой файлов установщик делает снимок. Если новая версия не прошла
  проверку работоспособности, он возвращает прежние файлы и состояние.
- Изменения firewall (UFW) включаются отдельно. До первого изменения правил на
  сервере запускается таймер отката, а новые правила остаются, только если
  удалось новое независимое SSH-подключение.

Подробнее: [docs/DEPLOY.ru.md](docs/DEPLOY.ru.md#managed-bootstrap).

## Другие возможности

- **Метрики**: текущие CPU, RAM и диск, а также
  [история](docs/METRICS_HISTORY.ru.md) от часа до семи дней.
- **Docker**: список, запуск, остановка и перезапуск контейнеров, потоковые логи.
- **Аудит безопасности**: конфигурация SSH, Fail2Ban, UFW, открытые порты, Docker.
  Подтверждённые риски показаны отдельно от проверок, которые не удалось
  завершить.
- **Целостность файлов**: отслеживание изменений в важных системных файлах,
  включается отдельно.
- **SSH-входы**: уведомления в Telegram через PAM hook и список доверенных IP, для
  которых уведомления не приходят.
- **Уведомления**: сообщения в Telegram о порогах CPU и диска и об изменениях
  безопасности.
- **Fleet push**: необязательная отправка минимального набора данных о состоянии в
  ваш собственный Hub, только исходящие соединения.
- **Интерфейс**: русский и английский языки.

Backend написан на Rust (Axum). Frontend на React встраивается в бинарный файл при
сборке, поэтому запускать нужно один сервис.

## Быстрый старт

### 1. Установка

Для tagged OSS releases скачивайте binary archive, `SHA256SUMS` и SBOM из
одного GitHub Release и проверяйте их перед использованием. Подробнее:
[docs/RELEASING.ru.md](docs/RELEASING.ru.md).

Используйте managed bootstrap только после zero-mutation dry run:

```bash
DEPLOY_HOST=server.example DEPLOY_DRY_RUN=1 ./scripts/bootstrap_server.sh
```

Defaults оставляют приложение на loopback и не меняют Docker, Nginx, UFW,
public HTTP, Docker-group access или PAM. Legacy entrypoints `deploy.sh` и
`provision.sh` остаются hard-stop. Actual invocation, explicit mutation flags,
rollback boundaries и ручная альтернатива описаны в
[docs/DEPLOY.ru.md](docs/DEPLOY.ru.md).

### 2. Конфигурация (`.env`)

Создайте `.env` из шаблона:
```bash
cp .env.example .env
```

Минимально необходимые переменные:
```env
AUTH_TOKEN=
```

Standalone local mode может сгенерировать токен для пустого значения. Managed
systemd mode требует заранее заданный сильный токен и иначе завершает startup.
Сгенерируйте токен и вставьте его в `.env`:
```bash
openssl rand -hex 32
```

Опционально:
```env
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
# Override только для standalone; не задавайте его для managed systemd service.
# DATABASE_URL=sqlite:mini-ops.db
SERVER_NAME=My-VPS-1
RUST_LOG=info
```

### 3. Запуск как managed service

Shipped unit оставляет код и конфигурацию root-owned, хранит mutable state в
`/var/lib/mini-ops`, ротирует PAM token в `/run/mini-ops` и применяет
`UMask=0077`, `ProtectSystem=strict`, `ProtectHome=true`. Exact команды
установки и проверки находятся в [docs/DEPLOY.ru.md](docs/DEPLOY.ru.md).

## Сетевые режимы

- **По умолчанию**: приложение слушает `127.0.0.1:3000`.
- **Внешний доступ**: отдельно настройте TLS и reverse proxy, VPN, tunnel или
  private network. Не публикуйте `3000` напрямую.

## Разработка

### Требования
- **Rust** (`1.93.0`)
- **Node.js** (`24.17.0`) и **npm** (`12.0.1`)
- **Docker**

### Локальный запуск

1. **Клон и установка Frontend**:
   ```bash
   git clone https://github.com/rg-onion/mini-ops.git
   cd mini-ops/frontend
   npm ci --strict-allow-scripts
   npm run build
   ```

2. **Запуск Backend**:
   ```bash
   cd ..
   cargo run
   ```

## Безопасность

Mini-Ops разработан с учетом безопасности:
- **Внутренний PAM-токен**: SSH alerts используют случайный токен,
  сгенерированный при старте и прочитанный localhost PAM hook.
- **Throttling SSH alerts**: повторные уведомления о SSH-входах ограничиваются
  по source IP.
- **Защищённый API**: все пользовательские маршруты API требуют `AUTH_TOKEN`.

Рекомендации для продакшена:
- Ставьте Mini-Ops за HTTPS reverse proxy (Nginx/Caddy/Cloudflare Tunnel).
- Не открывайте порты `3000` и `8090` публично без TLS. `3000` - само приложение,
  только на loopback; `8090` - порт по умолчанию для необязательного Nginx перед ним
  (`DEPLOY_NGINX_PORT`).
- Запускайте сервис от отдельного пользователя (non-root).
- Выполняйте обновления через документированный host deployment workflow с
  проверенным артефактом, backup, rollback point и проверками после изменения.

Подробнее: [docs/SECURITY.ru.md](docs/SECURITY.ru.md).

В репозитории реализован opt-in agent-side протокол Fleet observations, но нет
hosted Hub или встроенного Fleet server. Текущий implementation status, privacy
boundary и контракт receiver описаны в
[docs/CLOUD_PUSH.ru.md](docs/CLOUD_PUSH.ru.md) и
[docs/FLEET_INTEGRATION.ru.md](docs/FLEET_INTEGRATION.ru.md).

Индекс документации: [docs/README.md](docs/README.md).

## Вклад в проект (Contributing)

Мы рады любым вкладам! См. [CONTRIBUTING.ru.md](CONTRIBUTING.ru.md).

## Лицензия

Этот проект распространяется под лицензией [MIT License](LICENSE).
