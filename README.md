<div align="center">
  <img src="public/icon.png" alt="Застава" width="88" height="88" />

  # Застава (`Zastava`) v4.1.0

  **Защита от блокировок и утечек домашнего IP при работе с Claude, ChatGPT, Cursor, Antigravity, Codex и Gemini на macOS и Windows.** Мгновенно останавливает запросы к ИИ, если ваш VPN оборвался или сменил страну, помогает чисто заводить и разделять аккаунты и сохраняет локальные копии ваших чатов и правил проектов.

  [![Release](https://img.shields.io/github/v/release/kingbest1195/ai-antiban?style=for-the-badge&color=10b981&label=Release)](https://github.com/kingbest1195/ai-antiban/releases/latest)
  [![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%2B%20Intel-18181b?style=for-the-badge)](#установка)
  [![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-18181b?style=for-the-badge)](#установка)
  [![MIT](https://img.shields.io/badge/License-MIT-334155?style=for-the-badge)](LICENSE)
  [![zastava.site](https://img.shields.io/badge/Web-zastava.site-0f766e?style=for-the-badge)](https://zastava.site)

  <p align="center">
    <a href="https://github.com/kingbest1195/ai-antiban/releases/latest"><b>Скачать</b></a> ·
    <a href="https://zastava.site"><b>Сайт</b></a> ·
    <a href="CHANGELOG.md"><b>История изменений</b></a>
  </p>

  <img src="docs/screenshots/v4/01-overview.png" alt="Главный экран Заставы v4.1.0" width="85%" />
</div>

---

## Зачем Застава, если уже есть VPN?

Обычный VPN умеет тихо падать или переподключаться прямо посреди диалога. Браузеры и редакторы этого не ждут и отправляют следующий запрос с вашего домашнего адреса. Застава встаёт между программами и сетью как предохранитель.

| Что происходит в работе | Обычный VPN | Антидетект-браузер | Застава |
| :--- | :---: | :---: | :---: |
| **Обрыв VPN посреди работы** | Запрос уходит с домашнего IP | Не защищает | **Мгновенная остановка до отправки** |
| **Редакторы и терминал (`Cursor`, `VS Code`, `Claude Code`, `Codex`)** | Часто игнорируют системный VPN | Не работает | **Защищены и проверяются по трафику** |
| **Изоляция нескольких аккаунтов** | Один профиль на всё | Дорогая подписка | **Бесплатная «Чистая комната» 1:1** |
| **Телеметрия и ошибки входа** | Не решает | Не решает | **Тишина Claude и Щит Antigravity** |
| **Локальные бэкапы чатов и правил** | Нет | Нет | **Бункер с автосохранением и ZIP** |

---

## Как Застава работает на практике

### 1. Стоп-кран при обрыве VPN и компактный режим

Если VPN неожиданно отключился или перепрыгнул в другую страну, Застава мгновенно перехватывает запрос к ИИ и показывает окно с понятной причиной. Можно нажать **«Пауза до смены сети»** или дождаться возврата маршрута — когда VPN вернётся, появится тихое зелёное уведомление. На узких экранах окно аккуратно сворачивается в компактную боковую панель с иконками.

<p align="center">
  <img src="docs/screenshots/v4/03-intercept-popup.png" alt="Окно перехвата при обрыве или смене локации VPN" width="48%" />
  <img src="docs/screenshots/v4/02-overview-compact.png" alt="Компактный режим окна Заставы" width="48%" />
</p>

### 2. Тишина Claude и защита всех программ

Одним кликом отключает отправку отчётов о сбоях и встроенных опросов Claude — без поломки Remote Control и часового кеша промптов, защищает от автозапуска Claude Desktop до включения Заставы и позволяет держать отдельные профили под разные аккаунты. Во вкладке программ видно реальное покрытие браузеров, десктопных приложений, редакторов и терминальных агентов (`Cursor`, `VS Code`, `Windsurf`, `Claude Code`, `Codex`, `Gemini CLI`).

<p align="center">
  <img src="docs/screenshots/v4/05-claude-silence.png" alt="Тишина Claude и профили Claude Desktop" width="48%" />
  <img src="docs/screenshots/v4/04-programs.png" alt="Защита браузеров, приложений и редакторов кода" width="48%" />
</p>

### 3. Вход в Antigravity и перенос инструкций за 1 клик

Щит Antigravity проверяет 5 ключевых точек перед входом в Google AI, чтобы не ловить ошибку `400` и несоответствие региона. Рядом работает перенос правил проекта между `CLAUDE.md`, `AGENTS.md` и `.gemini/GEMINI.md` в один клик — с автоматическим вырезанием секретов и резервной копией.

<p align="center">
  <img src="docs/screenshots/v4/06-antigravity-shield.png" alt="Щит Antigravity: 5 проверок перед входом" width="48%" />
  <img src="docs/screenshots/v4/07-antigravity-teleport.png" alt="Перенос инструкций между ИИ-редакторами в 1 клик" width="48%" />
</p>

### 4. Чистая комната, оценка риска и Бункер

Для нового или запасного аккаунта «Чистая комната» поднимает отдельный браузер по принципу «1 комната — 1 аккаунт и маршрут». Экран аккаунтов честно оценивает риск блокировки и помогает безопасно убрать локальные следы на компьютере, а «Бункер» автоматически сохраняет ваши переписки и проекты локально, умеет выгружать их в ZIP-архив и готовить переезд в другой ИИ.

<p align="center">
  <img src="docs/screenshots/v4/09-clean-room.png" alt="Чистая комната и отдельный браузер" width="48%" />
  <img src="docs/screenshots/v4/11-bunker.png" alt="Локальный Бункер: бэкапы, ZIP и переезд в другой ИИ" width="48%" />
</p>
<p align="center">
  <img src="docs/screenshots/v4/10-accounts-risk.png" alt="Оценка риска и безопасная очистка следов" width="52%" />
</p>

### 5. Быстрая проверка перед работой, маршруты и бесплатные гайды

Перед важной сессией или оплатой подписки Застава за ~3 секунды проверяет сеть, часовой пояс, конфликты VPN и приватность клиента с откатом правок в один клик. Для каждого ИИ-сервиса можно оставить текущий VPN или задать собственный узел (мультимаршруты видны прямо в шапке, а встроенное обновление работает даже через активный маршрут Заставы), а в разделе «Гайды» собраны пошаговые инструкции по настройке своего VPS, оплате картой/СБП, выбору номера для SMS и защите системы.

<p align="center">
  <img src="docs/screenshots/v4/12-preflight-checks.png" alt="Быстрая проверка перед запуском работы с ИИ" width="48%" />
  <img src="docs/screenshots/v4/13-guides.png" alt="Бесплатные пошаговые гайды по VPS, оплате и защите ОС" width="48%" />
</p>
<p align="center">
  <img src="docs/screenshots/v4/08-connect-routes.png" alt="Маршруты подключения по каждому ИИ-сервису" width="52%" />
</p>

---

## Установка

Готовые установщики собираются в GitHub Actions прямо из исходного кода этого репозитория.

| Платформа | Как скачать и установить | Примечание |
| :--- | :--- | :--- |
| **macOS** *(Apple Silicon и Intel)* | [Скачать `.dmg`](https://github.com/kingbest1195/ai-antiban/releases/latest) или через Homebrew:<br>`brew install --cask kingbest1195/zastava/zastava` | Если Gatekeeper предупредит о неподписанном приложении, выполните в терминале:<br>`xattr -cr /Applications/Zastava.app` |
| **Windows 10 / 11** *(x64)* | [Скачать `-setup.exe`, `.msi` или portable `.zip`](https://github.com/kingbest1195/ai-antiban/releases/latest)<br>**Scoop:** `scoop bucket add zastava https://github.com/kingbest1195/scoop-zastava && scoop install zastava`<br>**Winget:** `winget install Zastava.Zastava` | Рекомендуется `-setup.exe` (поддерживает автообновление и быстрый откат на прошлую версию). |

---

## Приватность и честные ограничения

* **Работает полностью локально.** Открытый код под лицензией [MIT](LICENSE) без аналитики, аккаунтов и собственных серверов сбора данных.
* **Не читает переписку и не расшифровывает HTTPS.** Застава не устанавливает корневые сертификаты: содержимое ваших чатов, промптов и кода остаётся зашифрованным и никуда не передаётся. Подробный список сетевых обращений — в [PRIVACY.md](PRIVACY.md).
* **Дружелюбна к антивирусам.** На Windows используются стандартные системные механизмы Windows без скрытых консольных скриптов, чтобы защитники системы не давали ложных срабатываний.
* **Честно о текущих ограничениях:**
  * Пока завершается оформление официальной подписи кода для macOS и Windows, при первом запуске системы могут показывать стандартное предупреждение о неизвестном разработчике.
  * Приложение **Codex Desktop (MSIX)** на Windows из-за встроенной изоляции магазина приложений обходит системный маршрут прокси — для него используйте системный VPN на весь компьютер либо работайте через `Codex CLI` и поддерживаемые редакторы (`VS Code`, `Cursor`) под защитой Заставы.

---

## Политика подписи кода (SignPath Foundation) / Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

* **Роли команды (Team Roles):** роли **Committers**, **Reviewers** и **Approvers** закреплены за мейнтейнерами репозитория [`kingbest1195/ai-antiban`](https://github.com/kingbest1195/ai-antiban). Все изменения и релизные сборки проходят проверку и одобрение перед публикацией.
* **Происхождение сборок (Build Provenance):** все релизные бинарные файлы и установщики собираются исключительно в **GitHub Actions** из публичных коммитов и тегов репозитория по открытому пайплайну [`.github/workflows/release.yml`](.github/workflows/release.yml) (с криптографическими аттестациями происхождения **GitHub Build Provenance / SLSA** и проверкой подписи обновлений **minisign**).
* **Политика приватности (Privacy Policy):** приложение работает по принципу **Zero-Telemetry** и **Zero-MITM** — без аналитики, отслеживания пользователей и собственных серверов сбора данных. Полный перечень внешних сетевых обращений приведён в [PRIVACY.md](PRIVACY.md), политика безопасности — в [SECURITY.md](SECURITY.md).

---

<details>
<summary>Сборка из исходников</summary>

Требования: **Node.js 22+**, **pnpm 9+**, **Rust stable** (`cargo`).

```bash
git clone https://github.com/kingbest1195/ai-antiban.git
cd ai-antiban
pnpm install
cargo test --manifest-path src-tauri/Cargo.toml
pnpm test
pnpm tauri dev
pnpm tauri build
```

</details>

[История изменений (CHANGELOG)](CHANGELOG.md) · [Приватность](PRIVACY.md) · [Безопасность](SECURITY.md) · [Лицензия MIT](LICENSE)
