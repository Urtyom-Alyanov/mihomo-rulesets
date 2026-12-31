## Исходники правил (`source/`)

Файлы из этой папки автоматически собираются скриптом [build.py](../scripts/build.py) в `.yaml`, `.list` и бинарный `.mrs` (через `mihomo convert-ruleset`) и публикуются в GitHub Releases (`latest`).

### 1. Локальные списки (автообнаружение)

Достаточно положить текстовый файл в любую подпапку `source/`:

- **`<name>.domain.txt`** — доменный список (`behavior: domain`):
  - По умолчанию домены без префикса (`example.com`) преобразуются в `+.example.com` (домен + все поддомены).
  - Чтобы указать точное совпадение без поддоменов, добавь префикс `=` (`=example.com`).
  - Поддерживаются комментарии `# ...` и пустые строки.
- **`<name>.ipcidr.txt`** — список IP/подсетей (`behavior: ipcidr`):
  - Поддерживает IPv4 и IPv6, автоматически схлопывает пересекающиеся подсети.

На выходе в релизе появятся `<name>.yaml`, `<name>.list` и `<name>.mrs`.

### 2. Внешние и составные списки (`sources.json`)

В [sources.json](sources.json) описываются внешние источники (поддерживаются текстовые `.txt`/`.lst`, Mihomo `.yaml` и sing-box `.json` rule-sets). Доступные поля записи:

- `name` — имя выходного набора (`<name>.yaml`, `<name>.list`, `<name>.mrs`).
- `behavior` — `domain` или `ipcidr`.
- `enabled` — `true` / `false`.
- `urls` — список URL (одинаковые URL кэшируются в рамках одной сборки).
- `filter_regex` *(опционально)* — регулярка для фильтрации записей из `urls`.
- `include` / `exclude` — пути к локальным файлам дополнений и исключений.
- `include_entries` / `exclude_entries` *(опционально)* — встроенные списки дополнений/исключений прямо в JSON.

### Локальная проверка

```bash
# Только валидация lists/ и локальных исходников source/
python3 scripts/build.py --validate-only

# Полная сборка всех источников без компиляции .mrs
python3 scripts/build.py --no-mrs
```
