## Прокси-правила для Mihomo

Данный репозиторий содержит наборы правил маршрутизации для прокси-ядра **Mihomo** (в первую очередь под российские блокировки), а также кроссплатформенные списки приложений (Windows, Linux, macOS, Android).

Все готовые файлы (`.mrs`, `.yaml`, `.list`) автоматически собираются через GitHub Actions (при пуше в `main` и ежедневно в 04:00 UTC) и публикуются в rolling-релиз **[Releases (`latest`)](https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest)**.

Постоянный формат ссылок:
```text
https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/<имя_файла>
```

---

### Доступные наборы правил

#### Приложения (`behavior: classical`, формат `yaml`)

> Бинарный формат `.mrs` в Mihomo поддерживает только `domain` и `ipcidr`, поэтому списки с `PROCESS-NAME` распространяются в `.yaml`.

| Файл | Назначение | Платформы |
| :--- | :--- | :--- |
| `games.yaml` | Игры, античиты, Steam, FACEIT / CyberShoke | Windows, Linux, macOS, Android |
| `ru-apps.yaml` | Российские сервисы и приложения (без браузеров и антивирусов) | Android, Windows, Linux, macOS |
| `local-apps.yaml` | LAN-приложения (KDE Connect, LocalSend, Syncthing, DroidCam, Moonlight/Sunshine, Home Assistant, роутеры, WoL и др.) | Android, Windows, Linux, macOS |

#### Блокировки РФ и проксирование (`.mrs`, `.yaml`, `.list`)

| Набор | Behavior | Описание |
| :--- | :--- | :--- |
| `ru-bundle` | `domain` | Сборный бандл (`itdoginfo` + `antifilter-community` + `no-russia-hosts`) |
| `itdoginfo-inside-russia` | `domain` | Домены из `itdoginfo/allow-domains` (Russia) |
| `antifilter-community` | `domain` | Домены из `community.antifilter.download` |
| `no-russia-hosts` | `domain` | Хосты из `no-russia-hosts` |
| `rknasnblock` | `ipcidr` | Подсети ASN, заблокированных РКН |
| `re-filter-domains` | `domain` | Домены из `Re-filter-lists` |
| `re-filter-ip` | `ipcidr` | IP-подсети из `Re-filter-lists` (`ipsum.lst`) |
| `re-filter-ech` | `domain` | ECH-домены (`singbox-ech-list`) |
| `re-filter-noech` | `domain` | Non-ECH домены (`singbox-ech-list`) |
| `category-ban-ru` | `domain` | Заблокированные `.ru`/`.su`/`.рф` и др. домены (для проксирования поверх `*.ru -> DIRECT`) |

#### Белые списки, блокировка рекламы, Discord и торренты (`.mrs`, `.yaml`, `.list`)

| Набор | Behavior | Описание |
| :--- | :--- | :--- |
| `ru-mobile-whitelist-domains` | `domain` | Белый список доменов мобильного интернета РФ |
| `ru-mobile-whitelist-ip` | `ipcidr` | Белый список CIDR мобильного интернета РФ |
| `oisd-small` / `oisd-big` | `domain` | Блокировка рекламы и трекеров (OISD) |
| `oisd-nsfw-small` / `oisd-nsfw-big` | `domain` | Блокировка рекламы + NSFW (OISD) |
| `bld-agregator` | `domain` | Агрегированный список блокировки рекламы (`m0zgen/bld-agregator`) |
| `discord-voice-ip` | `ipcidr` | IP голосовых серверов Discord |
| `torrent-websites` | `domain` | Торрент-сайты (обычно `PROXY`) |
| `torrent-trackers` | `domain` | Торрент-трекеры (обычно `DIRECT`) |

---

### Пример подключения в Mihomo

<details>
<summary>Показать пример конфига</summary>

```yaml
rule-providers:
  # Прямые приложения (classical -> yaml)
  games:
    type: http
    behavior: classical
    format: yaml
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/games.yaml
    path: ./rulesets/games.yaml
    interval: 86400

  ru-apps:
    type: http
    behavior: classical
    format: yaml
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/ru-apps.yaml
    path: ./rulesets/ru-apps.yaml
    interval: 86400

  local-apps:
    type: http
    behavior: classical
    format: yaml
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/local-apps.yaml
    path: ./rulesets/local-apps.yaml
    interval: 86400

  # Домены и IP (domain / ipcidr -> mrs)
  ru-bundle:
    type: http
    behavior: domain
    format: mrs
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/ru-bundle.mrs
    path: ./rulesets/ru-bundle.mrs
    interval: 86400

  rknasnblock:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/rknasnblock.mrs
    path: ./rulesets/rknasnblock.mrs
    interval: 86400

  discord-voice-ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/discord-voice-ip.mrs
    path: ./rulesets/discord-voice-ip.mrs
    interval: 86400

  oisd-small:
    type: http
    behavior: domain
    format: mrs
    url: https://github.com/Urtyom-Alyanov/mihomo-rulesets/releases/latest/download/oisd-small.mrs
    path: ./rulesets/oisd-small.mrs
    interval: 86400

rules:
  - RULE-SET,oisd-small,REJECT
  - RULE-SET,local-apps,DIRECT
  - RULE-SET,ru-apps,DIRECT
  - RULE-SET,games,DIRECT
  - RULE-SET,ru-bundle,PROXY
  - RULE-SET,discord-voice-ip,PROXY
  - RULE-SET,rknasnblock,PROXY
  - MATCH,DIRECT
```

</details>

---

### Примечания по платформам

- **Linux / macOS (Wine / Proton / CrossOver):** Mihomo определяет процесс через `/proc/<pid>/exe` (Linux) и `proc_pidpath` (macOS), поэтому игры через Proton/Wine видятся как `wine64-preloader` / `wine64`, а не как `.exe`. Нативные клиенты определяются напрямую.
- **Android:** `PROCESS-NAME` матчится по Application ID пакета (например, `com.mojang.minecraftpe`).
- **iOS:** из-за ограничений Apple NetworkExtension правила `PROCESS-NAME` на iOS не работают — применяются только `DOMAIN` / `IP-CIDR` наборы.

---

### Структура репозитория и локальная проверка

- `lists/` — ручные `classical` YAML-списки (`games`, `ru-apps`, `local-apps`).
- `source/` — манифест внешних источников ([sources.json](source/sources.json)) и локальные `.domain.txt` / `.ipcidr.txt` списки (подробнее в [source/README.md](source/README.md)).
- `scripts/build.py` — валидация, нормализация, схлопывание CIDR и сборка `.yaml` / `.list` / `.mrs`.

```bash
# Проверка синтаксиса, регулярок и дубликатов
python3 scripts/build.py --validate-only
```

---

### Другие наборы правил, которые могут вам понадобиться

- [legiz-ru/mihomo-rule-sets](https://github.com/legiz-ru/mihomo-rule-sets) — во многом этот набор основан на этом, но с добавлениями и рефакторингом от меня.
- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) — официальный набор правил от команды MetaCubeX, содержит ASN/GeoIP/GeoSite.
- [PentiumB/CDN-RuleSet](https://github.com/PentiumB/CDN-RuleSet) — содержит правила для CDN-серверов вроде Cloudflare.

---

_Лицензировано под MIT/Apache-2.0, коммиты приветствуются_
