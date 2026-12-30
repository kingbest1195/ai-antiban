## Застава ${VERSION} — надёжный macOS FullVPN, исправленный NE/DNS/loopback, Windows-бэклог и радар сбросов лимитов

Патч **Застава ${VERSION}** для **macOS** и **Windows**: исправлена перезагрузка `mihomo` и определение физического uplink в macOS FullVPN, убраны loopback-маршруты и DNS/FakeIP-конфликты в `PacketTunnelProvider`, улучшена сериализация handover конкурирующих VPN, добавлен честный гейтинг «Покрыть весь интернет» для прокси-маршрутов, предупреждение Codex MSIX в Pre-Flight, исправлены хвосты Windows-аудита и обновлена карточка «Темп и сбросы лимитов».

<p align="center">
  <img src="https://raw.githubusercontent.com/kingbest1195/ai-antiban/main/docs/screenshots/v51/01-overview.png" alt="Главный экран Заставы v5.1.2" width="85%" />
</p>
<p align="center">
  <img src="https://raw.githubusercontent.com/kingbest1195/ai-antiban/main/docs/screenshots/v51/02-connect-full.png" alt="Подключение, серверы и маршруты" width="58%" />
  <img src="https://raw.githubusercontent.com/kingbest1195/ai-antiban/main/docs/screenshots/v51/03-tray-popover.png" alt="Живой трей с квотами" width="30%" />
</p>

<!-- Maintainer release checklist (F5.3): после публикации релиза обязательно подать релизный Windows .exe / установщик в Microsoft WDSI (Security Intelligence — False Positive). -->

---

### Что исправлено и улучшено в ${VERSION}

#### 1. macOS FullVPN, `mihomo` и Network Extension
* Исправлена перезагрузка конфига `mihomo` в macOS FullVPN (`PUT /configs?force=true` с `{"payload": ...}` и атомарным сохранением `mihomo-runtime.json`).
* Добавлен fallback определения физического uplink (`SCDynamicStore` + `getifaddrs`) при уже активном VPN.
* Устранены DNS/FakeIP-конфликты: домены узлов добавлены в `fake-ip-filter`, разведены `PROXY_SERVER_NAMESERVERS` и `ZASTAVA_PROBE_RULES`, добавлена привязка DNS к `#<iface>`.
* Сериализован handover (`ne_op_lock` + `lifecycle_lock.try_lock()`): конкурирующие VPN отключаются до `resolve_primary_interface`, FakeIP/loopback/IPv4-mapped адреса исключены из NE excluded CIDRs.
* В `PacketTunnelProvider.swift` убраны loopback-маршруты, добавлены `isLoopbackIPv4`/`isLoopbackIPv6`, remote/server address переведён на `198.19.0.2`, а `ZastavaNeHost` выдаёт явную диагностику IPC.

#### 2. Windows, Pre-Flight и честные статусы
* Прокси-only маршруты (`zst_gift_*` / legacy `Route`) теперь честно гейтятся для режима «Покрыть весь интернет» с понятным объяснением ограничений.
* В Pre-Flight для **Codex Desktop (MSIX)** на Windows при `tun_elevated == false` возвращается явное предупреждение об обходе PAC.
* Дедуплицирован счётчик серверов, исправлен hero-статус и чип бэкенда при остановленном туннеле, разделены состояния `busyAction` в окне отключения маршрута.
* Исправлен сброс `provider_gates` и гонка `set_gate_reason` при ручном handover, уточнён `is_zastava_wintun_adapter`, добавлен нативный (Zero-LOLBin) экспорт `os_version` в диагностический бандл Windows и `#[cfg(not(target_os = "windows"))]` на `app_clone.restart()` в апдейтере.

#### 3. «Темп и сбросы лимитов» и CI/нотаризация
* Обновлена карточка **«Темп и сбросы лимитов»** (`PlanRoiCard`) с opt-in поддержкой `ZASTAVA_AI_SIGNALS_URL`.
* В `.github/workflows/release.yml` добавлена инъекция `com.apple.application-identifier` и `com.apple.developer.team-identifier` в `ZastavaApp.entitlements`, проверка `codesign` и жёсткие таймауты для `notarytool`.

---

### Скачать и обновиться

| Платформа | Файл релиза / Пакетный менеджер | Как установить или обновиться |
| :--- | :--- | :--- |
| **macOS (Apple Silicon и Intel)** | `Zastava_5.1.2_universal.dmg` / Homebrew | Откройте `.dmg` и перетащите **Zastava** в `/Applications`, либо:<br>`brew install --cask kingbest1195/zastava/zastava` |
| **Windows 10/11 (x64)** | `Zastava_5.1.2_x64-setup.exe` / `Zastava_5.1.2_x64_en-US.msi` / `Zastava_5.1.2_windows-x64-portable.zip` / Scoop / Winget | Рекомендуется `-setup.exe` (NSIS) или portable `.zip`.<br>`scoop install zastava` · `winget install Zastava.Zastava` |
| **Обновление внутри приложения** | `Zastava_universal.app.tar.gz`, `*.sig`, `latest.json` | **Настройки → Обновления → «Проверить обновления»** или `⌘K` (обновления проверяются криптоподписью minisign) |

> **Подсказка для macOS:** при первом включении режима **«Покрыть весь интернет»** разрешите сетевое расширение **Zastava** в *Системных настройках → Конфиденциальность и безопасность / Сетевые расширения* — приложение само откроет нужный раздел и подключит системный туннель сразу после включения тумблера.

> **Лицензия:** клиент Заставы полностью бесплатен и открыт под лицензией **MIT** (без расшифровки переписок и без скрытой телеметрии). Встроенный движок `mihomo` работает в изолированном процессе по лицензии **GPLv3** (тексты лицензий включены в [`THIRD_PARTY_LICENSES/`](https://github.com/kingbest1195/ai-antiban/tree/main/THIRD_PARTY_LICENSES) и релизные пакеты). Подробный технический список изменений — в [CHANGELOG.md](https://github.com/kingbest1195/ai-antiban/blob/main/CHANGELOG.md).
