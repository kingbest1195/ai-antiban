<div align="center">
  <img src="public/icon.png" alt="Застава" width="88" height="88" />

  # Застава (`Zastava`) v5.1.2

  **100% бесплатная open-source утилита под лицензией MIT (с изолированным sidecar `mihomo` под GPLv3) для macOS и Windows: встроенный VPN/прокси-движок с маршрутизацией уровня v2box/Happ, официальная подпись Apple Developer ID и Microsoft Azure, защита от утечек IP, локальный контроль квот и гигиена среды ИИ (`Claude`, `ChatGPT`, `Cursor`, `Antigravity`, `Codex`, `Gemini`).**

  [![Release](https://img.shields.io/github/v/release/kingbest1195/ai-antiban?style=for-the-badge&color=10b981&label=Release)](https://github.com/kingbest1195/ai-antiban/releases/latest)
  [![macOS](https://img.shields.io/badge/macOS-Signed%20%26%20Notarized-18181b?style=for-the-badge)](#установка)
  [![Windows](https://img.shields.io/badge/Windows-Azure%20Signed%20%2B%20WinTun-18181b?style=for-the-badge)](#установка)
  [![MIT](https://img.shields.io/badge/License-MIT-334155?style=for-the-badge)](LICENSE)

  <p align="center">
    <a href="https://github.com/kingbest1195/ai-antiban/releases/latest"><b>Скачать</b></a> ·
    <a href="CODE_SIGNING_POLICY.md"><b>Code Signing Policy</b></a> ·
    <a href="PRIVACY.md"><b>Приватность</b></a> ·
    <a href="CHANGELOG.md"><b>История изменений</b></a>
  </p>

  <img src="docs/screenshots/v51/01-overview.png" alt="Главный экран Заставы v5.1.2" width="85%" />
</div>

---

## Зачем Застава, если уже есть VPN?

Обычный VPN умеет тихо падать или прыгать на соседний сервер прямо посреди диалога. Браузеры, IDE и терминал этого не ждут и отправляют следующий запрос с вашего домашнего IP. Застава объединяет встроенный клиент маршрутизации и предохранитель от утечек в одном окне.

| Что происходит в работе | Обычный VPN | Антидетект-браузер | Застава v5.1.2 |
| :--- | :---: | :---: | :---: |
| **Обрыв VPN или прыжок IP посреди работы** | Запрос уходит с домашнего IP | Не защищает | **Мгновенный стоп-кран + Strict IP Pinning и 4ч пауза** |
| **Редакторы и терминал (`Cursor`, `VS Code`, `Claude Code`, `Codex`)** | Часто идут мимо прокси | Не работает | **Системный L3 TUN (macOS / WinTun) + проверка трафика** |
| **Правила, подписки и переезд с v2box / Happ** | Ручные конфиги | Нет | **Мульти-подписки, пинг, `v2box://routes`, Happ/Xray JSON** |
| **Изоляция нескольких аккаунтов** | Один профиль на всё | Дорогая подписка | **Бесплатная «Чистая комната» + Keychain / Credential Manager** |
| **Телеметрия и ошибки входа** | Не решает | Не решает | **Тишина Claude и Реаниматор Antigravity** |
| **Лимиты ИИ и среда агента** | Не следит | Не следит | **Живой трей с квотами и защита настроек ИИ** |

---

## Что нового в v5.1.2

* **Патч стабильности v5.1.2:** надёжная перезагрузка `mihomo` и физический uplink fallback в macOS FullVPN, исправленные DNS/FakeIP и loopback-маршруты в `PacketTunnelProvider`, строгий порядок отключения конкурирующих VPN, честный гейтинг «Покрыть весь интернет» для прокси-ключей, предупреждение Codex MSIX в Pre-Flight, нативный `os_version` в диагностике Windows, обновлённая карточка «Темп и сбросы лимитов» и харденинг macOS-нотаризации в CI.

* **Патч стабильности v5.1.1:** корректная работа `developer.apple.com` через «Покрыть весь интернет» без влияния на системные сервисы macOS, убрана стартовая ошибка на вкладке «Подключение» и гонка TCP в `zastava-tun2socks`, честные красные статусы паузы в санкционных регионах и при `trust_score = 0`, 3-й резервный канал доставки баг-репортов, исправленное распознавание внешнего VPN/TUN (`Happ`, `sing-box`, `Clash`), защита `localhost` от FakeIP, ретраи обновлений и фиксы вёрстки на компактных окнах (`420×660`, `352×440`).

* **Новый интерфейс DS v5.1 и паритет с iOS:** обновлённый семантический верх по статусу защиты, живой маскот-страж, 3-вкладочное «Подключение» (`Серверы`, `Правила`, `Готовые серверы`) с защитой от случайного удаления, обновлённое окно трея (`352×580`), окно перехвата (`500×620`) и локальная страница проверки в «Чистой комнате».
* **Объёмный 3D-логотип Antigravity, 6 узнаваемых иконок ИИ и 59 SVG-флагов:** чёткие векторные флаги стран (без букв вместо эмодзи на Windows), раздельные иконки `Claude`, `ChatGPT`, `Gemini`, `Antigravity`, `Codex` и `Cursor`, а также 3D-логотип на экране Antigravity.
* **Радар сбросов лимитов, Чек окупаемости и Zero-Leak карточка:** локально отслеживает внеочередные сбросы квот (включая `Claude`), оценивает реальную окупаемость подписок и создаёт карточку для соцсетей (`1080×1350` и `1600×900`) с автоматическим вырезанием IP, путей, ключей и личных данных.
* **Read-only радар скрытых модулей Claude Desktop:** 100% пассивная проверка установленного `Claude.app` на известные и подозрительные бинарные модули (`.wasm`, высокоэнтропийные файлы и новые модули после обновлений) — **без изменений файлов приложения, без риска бана и без отправки данных наружу**.
* **Готовность к сопряжению с iOS Companion:** зашифрованный протокол переноса маршрутов и настроек (статический и анимированный QR, локальная сеть с PIN, файл `.zstvbackup`), который автоматически активируется после выхода iOS-клиента.
* **Прежние гарантии безопасности:** полностью бесплатный клиент, **Zero-MITM** и **Zero-LOLBin** на Windows (только нативные Win32/COM API без скрытых вызовов `powershell`/`cmd`).

---

## Как Застава работает на практике

### 1. Встроенный движок, два режима покрытия и маршрутизация уровня v2box / Happ

В версии **5.1.2** Застава работает полностью самостоятельно без стороннего VPN-приложения (и при желании — поверх **«Вашего VPN»**):
* **Мульти-подписки и разные страны под ИИ:** вставляйте ключи и подписки `vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `zastava://` или обычные прокси в одно поле, проверяйте пинг по серверам и назначайте отдельные страны для **Claude**, **ChatGPT**, **Gemini** и **Antigravity**.
* **Два понятных режима покрытия:**
  * **«Покрыть только ИИ»** — нейросети и выбранные сервисы идут через сервер, а банки, Госуслуги и российские сайты работают напрямую без тормозов.
  * **«Покрыть весь интернет»** — весь компьютер (кроме российских сайтов) идёт через нативный системный туннель: на **macOS** через подписанный **System Extension `NEPacketTunnelProvider` (L3 TUN)**, на **Windows 10/11** через нативный **WHQL `WinTun`**.
* **Маршрутизация как в v2box / Happ:** 3 готовых пресета (`RU/банки напрямую`, `соцсети и видео через сервер`, `блокировка рекламы и трекеров`), 9 типов правил (домен, точный домен, ключевое слово, regex, IP/подсеть, порт UDP/TCP, `GeoSite`, `GeoIP`, программа), импорт `v2box://routes` и Happ / Xray / V2RayN JSON в 1 клик, а также 6 источников Geo-баз (`MetaCubeX`, `runetfreedom`, `Loyalsoldier`, `v2fly`, `Iran` или свой URL / локальные `.dat`).

<p align="center">
  <img src="docs/screenshots/v51/02-connect-full.png" alt="Единый экран Подключение с мульти-подписками, пингом и маршрутами" width="60%" />
  <img src="docs/screenshots/v51/03-tray-popover.png" alt="Живое окно системного трея с квотами" width="32%" />
</p>
<p align="center">
  <img src="docs/screenshots/v51/10-overview-compact.png" alt="Компактный режим обзора Заставы" width="48%" />
  <img src="docs/screenshots/v51/11-connect-compact.png" alt="Компактный режим экрана Подключение" width="48%" />
</p>
<p align="center">
  <img src="docs/screenshots/v51/03-intercept-popup.png" alt="Окно перехвата при обрыве или смене локации VPN" width="52%" />
</p>

### 2. Усиленный антибан: Strict IP Pinning, 4-часовая пауза и стабильность сети

* **Strict IP Pinning + модалка перепривязки:** при смене выходного IP у сервера Застава блокирует утечку до вашего подтверждения нового адреса в 1 клик.
* **Автоматическая 4-часовая пауза при прыжке IP/ASN:** фиксирует резкую смену провайдера/подсети за < 4 часов и выдерживает охлаждение после безопасного выхода из Claude.
* **Zero-Popup-Flash и macOS `configd` (#8):** убрано лишнее мигание всплывающих окон при восстановлении сети, добавлена устойчивость к смене Wi-Fi, выходу из сна и конфликтам со сторонними VPN (`V2BOX Pro`, `AmneziaVPN`).

### 3. Усиленная изоляция Claude, живой трей и «Здоровье всех ИИ-аккаунтов»

Переключение профилей **Claude** изолирует десктопное приложение, `Claude CLI` и системное хранилище ключей (**Keychain** на macOS / **Windows Credential Manager** на Windows). «Тишина Claude» в 1 клик отключает отчёты и опросы без поломки Remote Control и кеша промптов. На главном экране и в **живом окне трея** видны шкалы квот (`Claude`, `Codex`, `Antigravity`) и быстрые кнопки подключения, а экран **«Здоровье всех ИИ-аккаунтов»** объединяет риски для `Claude`, `ChatGPT / OpenAI`, `Gemini / Antigravity` и `Codex / Cursor`.

<p align="center">
  <img src="docs/screenshots/v51/05-claude-profiles.png" alt="Тишина Claude и read-only радар скрытых модулей Claude Desktop" width="48%" />
  <img src="docs/screenshots/v51/04-programs.png" alt="Защита браузеров, приложений и редакторов кода" width="48%" />
</p>

### 4. Пульт квот и Реаниматор Antigravity в 1 клик

На главном экране и в окне трея работает **Пульт квот и комнат** для `Codex`, `Claude` и `Antigravity` (плюс опциональная проверка балансов `DeepSeek` и `OpenRouter` по личному API-ключу): расход по окнам (`Использовано` / `Осталось`) и таймер сброса считаются локально без чтения переписок и без сетевых запросов при обрыве (Fail-Closed). **Реаниматор Antigravity** проверяет причины ошибок входа и бережно обновляет сессию без потери настроек, расширений, проектов и `GEMINI.md`, а рядом работает двусторонний перенос правил (`CLAUDE.md` ↔ `AGENTS.md` ↔ `.gemini/GEMINI.md`) с вырезанием секретов.

<p align="center">
  <img src="docs/screenshots/v51/04-overview-quotas.png" alt="Пульт квот и активных программ на главном экране" width="48%" />
  <img src="docs/screenshots/v51/06-antigravity-shield.png" alt="Щит Antigravity: 5 проверок перед входом" width="48%" />
</p>
<p align="center">
  <img src="docs/screenshots/v51/07-antigravity-teleport.png" alt="Перенос инструкций между ИИ-редакторами в 1 клик" width="52%" />
</p>

### 5. Чистая комната («Постоянная работа» + `/zastava-preflight`), Проверки, Гайды и Бункер

* **«Чистая комната» на каждый день:** режим **«Постоянная работа»** для ежедневных рабочих профилей и встроенная стартовая вкладка **`/zastava-preflight`**, которая до входа в ИИ проверяет IP, страну, часовой пояс, язык и WebRTC — с включением маршрута в 1 клик.
* **Защита настроек ИИ и пресет «AI-Креатор»:** за ~3 секунды проверяет сеть, время, конфликты VPN и настройки ИИ (скрипты-хуки, скрытые символы в правилах, изменения файлов) с откатом **«Вернуть как было»**; на экране «Программы» доступен пресет **«AI-Креатор»** (`Midjourney`, `Higgsfield`, `Suno`, `Runway`, `Kling`).
* **Бункер, Гайды и «Твоя неделя в ИИ»:** локальные автобэкапы и ZIP-архивы в «Бункере», обновлённые **Гайды** с прямыми ссылками (бесплатная грузинская eSIM **Cellfie `+995`**, карта **TBC Bank**, актуальные тарифы) и интерактивная карточка **«Твоя неделя в ИИ»**.

<p align="center">
  <img src="docs/screenshots/v51/09-clean-room.png" alt="Чистая комната и отдельный браузер" width="48%" />
  <img src="docs/screenshots/v51/11-bunker.png" alt="Локальный Бункер: бэкапы, ZIP и переезд в другой ИИ" width="48%" />
</p>
<p align="center">
  <img src="docs/screenshots/v51/07-accounts-risk.png" alt="Оценка риска и здоровье всех ИИ-аккаунтов" width="48%" />
  <img src="docs/screenshots/v51/14-week-flex.png" alt="Ваша неделя в ИИ и Zero-Leak карточка" width="48%" />
</p>

<p align="center">
  <img src="docs/screenshots/v51/12-preflight-checks.png" alt="Быстрая проверка перед запуском работы с ИИ" width="48%" />
  <img src="docs/screenshots/v51/13-guides.png" alt="Бесплатные пошаговые гайды по VPS, оплате и защите ОС" width="48%" />
</p>

---

## Установка

Готовые установщики собираются в GitHub Actions прямо из исходного кода этого репозитория и проходят официальную подпись для обеих ОС.

| Платформа | Как скачать и установить | Примечание |
| :--- | :--- | :--- |
| **macOS** *(Apple Silicon и Intel)* | [Скачать `.dmg`](https://github.com/kingbest1195/ai-antiban/releases/latest) или через Homebrew:<br>`brew install --cask kingbest1195/zastava/zastava` | Подписано **Apple Developer ID** и нотаризовано в Apple (`Gatekeeper` проходит без команд в терминале). Для системного туннеля «Весь интернет» перенесите **Zastava** в `/Applications` и один раз включите тумблер в *Системных настройках → Сетевые расширения*. |
| **Windows 10 / 11** *(x64)* | [Скачать `-setup.exe`, `.msi` или portable `.zip`](https://github.com/kingbest1195/ai-antiban/releases/latest)<br>**Scoop:** `scoop bucket add zastava https://github.com/kingbest1195/scoop-zastava && scoop install zastava`<br>**Winget:** `winget install Zastava.Zastava` | Рекомендуется `-setup.exe` (NSIS) с автообновлением. `zastava.exe`, `mihomo.exe` и установщики подписаны через **Microsoft Azure Artifact Signing**, используется нативный **WHQL `wintun.dll`**. |

---

## Приватность и открытый код

* **Open Source (`MIT` + изолированный `mihomo` GPLv3):** основной код Заставы открыт под лицензией [MIT](LICENSE) без платных ограничений, аналитики и собственных серверов сбора данных. Для встроенного туннеля используется изолированный процесс `mihomo` под лицензией **GPLv3** (лицензии включены в [`THIRD_PARTY_LICENSES/`](THIRD_PARTY_LICENSES/) и релизные пакеты).
* **Zero-MITM:** Застава не устанавливает корневые сертификаты и не расшифровывает HTTPS — содержимое чатов, промптов и кода остаётся зашифрованным. Подробный список локальных файлов и сетевых запросов — в [PRIVACY.md](PRIVACY.md).
* **Zero-LOLBin на Windows:** системные операции выполняются строго через нативные Win32/COM API без скрытых вызовов `powershell`, `cmd`, `schtasks` и прочих консольных утилит.
* **Про Codex Desktop (MSIX) на Windows:** из-за встроенной изоляции магазина приложений он обходит обычный системный прокси — включите режим **«Покрыть весь интернет»** (нативный WinTun), чтобы защитить и его.

---

## Политика подписи кода / Code Signing Policy

* **macOS (Apple Developer ID & Notarization):** `Zastava.app` (включая `io.zastava.desktop.packet-tunnel.systemextension`, `libzastava_ne_host.dylib` и встроенный `mihomo`), `Zastava_universal.app.tar.gz` и `*_universal.dmg` подписываются сертификатом **Developer ID Application**, проходят **Apple Notarization** и проверку `codesign` / `spctl` / `xcrun stapler validate` в публичном CI.
* **Windows (Microsoft Azure Artifact Signing + WHQL WinTun):** официальные релизы для Windows подписываются через **Microsoft Azure Artifact Signing** (`zastava.exe`, `mihomo.exe`, `*-setup.exe`, `*.msi`) с сохранением оригинальной WHQL-подписи `wintun.dll` и поддержкой резервных провайдеров (SignPath Foundation OSS / eSigner) в CI.
* **Роли команды и аттестации (Provenance):** за выпуск релизов отвечает мейнтейнер [`@kingbest1195`](https://github.com/kingbest1195) с обязательной 2FA; сборки создаются только в публичном **GitHub Actions** ([`.github/workflows/release.yml`](.github/workflows/release.yml)) с **SLSA Build Provenance** и **minisign**-подписью автообновлений. Подробности и команды проверки — в [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md).
* **Удаление приложения (Uninstallation):** перед удалением закройте Заставу через меню в трее (приложение автоматически восстановит сетевые настройки). На **Windows** удалите через **Параметры Windows → Приложения → Установленные приложения**; на **macOS** перенесите `/Applications/Zastava.app` в Корзину (или `brew uninstall --cask zastava`).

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

[Политика подписи (Code Signing)](CODE_SIGNING_POLICY.md) · [Приватность](PRIVACY.md) · [Безопасность](SECURITY.md) · [История изменений (CHANGELOG)](CHANGELOG.md) · [Лицензия MIT](LICENSE)
