# ROADMAP — интеграция БДУ ФСТЭК в Trivy

Документ описывает архитектуру и поэтапный план развития форка. Решения зафиксированы на
основе анализа реальной выгрузки `vulxml.zip` (см. [README.md](README.md)).

## Принятые решения

- **Стратегия:** две фазы — сначала обогащение (A), затем полноценный источник детекта (B).
- **Способ интеграции:** форк `aquasecurity/trivy` + `aquasecurity/trivy-db`, upstream
  держим как git remote для регулярного rebase.
- **Язык:** Go (совпадает с Trivy и с вектором развития инструментария).
- **Потребитель вывода:** ksreport — обогащённые поля попадают в PDF/XLSX/HTML-отчёты.

## Как устроен пайплайн данных Trivy (контекст)

Trivy не крон­лит источники в рантайме. Пайплайн разнесён на три репозитория:

1. **`vuln-list-update`** — Go-краулеры источников (NVD, GHSA, OSV, distro secdb …),
   складывают нормализованный JSON в git.
2. **`trivy-db`** — билдер: читает JSON через реализации интерфейса `VulnSrc`
   (`Update` / `Get`) и пишет всё в **BoltDB**. Файл БД пакуется в OCI-артефакт
   (`ghcr.io/aquasecurity/trivy-db`).
3. **`trivy`** — сканер: качает готовую БД, матчит «пакет+версия → advisory».

Точки интеграции БДУ:

- **(1) Краулер/импортёр** — свой `cmd/bdu-import`: `vulxml.xml` → JSON (по записи на файл).
- **(2) trivy-db** — новый источник/bucket для данных ФСТЭК.
- **(3) trivy** — обогащение результата и вывод (`BDU-ID`, severity ФСТЭК).

---

## Фаза A — обогащение (CVE → BDU)

**Цель:** каждая CVE-находка Trivy получает идентификатор БДУ, уровень опасности и CVSS 2.0
ФСТЭК. Покрытие ~96% записей БДУ.

### A1. Импортёр `cmd/bdu-import`

- Стриминговый парсинг `vulxml.xml` через `encoding/xml` + `xml.Decoder.Token()`
  (файл 560 МБ — целиком в память не грузим).
- Нормализованная модель на запись:
  ```go
  type BDUEntry struct {
      ID            string    // BDU:2024-00001
      Name          string
      Description   string
      CVEs          []string  // из <identifiers type="CVE">
      CWEs          []string
      CVSS2Vector   string
      CVSS2Score    float64
      SeverityText  string    // «Высокий уровень опасности ...»
      SeverityLevel string    // нормализовано: CRITICAL/HIGH/MEDIUM/LOW
      Software      []Soft     // vendor/name/version (сырой текст) — задел под фазу B
      Sources       []string
      IdentifyDate  time.Time
      PublishDate   time.Time
      LastUpdate    time.Time
  }
  ```
- Нормализация уровня опасности: маппинг русского текста → `CRITICAL/HIGH/MEDIUM/LOW`.
- Вывод: JSON по файлу на запись (структура в духе `vuln-list`) для последующего билда БД.

### A2. Bucket `CVE → BDU` в trivy-db

- Новый источник в форке trivy-db, реализующий `VulnSrc`.
- BoltDB bucket: ключ — `CVE-ID`, значение —
  `{bdu_id, fstec_severity, cvss2_score, cvss2_vector, url}`.
- У одной CVE может быть несколько BDU-записей — хранить срез.
- Регистрация источника в билдере, чтобы `trivy-db build` собирал bucket из JSON фазы A1.

### A3. Обогащение в trivy

- В `pkg/vulnerability` (`FillInfo` / клиент к БД) при заполнении деталей CVE подтягивать
  запись БДУ и класть в существующие мульти-источниковые поля:
  - `VendorSeverity["fstec-bdu"]` — родная градация ФСТЭК;
  - `CVSS["fstec-bdu"]` — CVSS 2.0 (score + вектор);
  - `References` += ссылка на бюллетень БДУ.
- Добавить поле `PrimaryURL`-совместимый идентификатор БДУ в `types.DetectedVulnerability`
  (например `VendorIDs` / кастомное `BDUID`).

> Trivy изначально спроектирован под несколько источников severity (`map[SourceID]`),
> поэтому `fstec-bdu` встаёт как ещё один источник, а не как хак.

### A4. Вывод и потребление

- Колонка `BDU-ID` в table-репортере; поле в JSON-репортере.
- Стыковка с ksreport: поля БДУ → колонки в PDF/XLSX.
- Флаг CLI, например `--bdu` / `--fstec`, для включения обогащения.

### Критерий готовности фазы A

`trivy image <img> --format json` содержит для известных CVE непустые `BDU-ID`,
`fstec-severity` и CVSS 2.0; ksreport отображает их в отчёте.

---

## Фаза B — БДУ как источник детекта

**Цель:** ловить уязвимости по данным БДУ, включая BDU-only записи (~4% без CVE).
Существенно сложнее: узкое место — не экосистемы пакетов, а **парсинг русскоязычных
диапазонов версий** и нормализация vendor/product.

### B1. Парсер диапазонов версий

- Грамматика для форм: «от X до Y включительно», «до X», «X и ниже», «X - Y», перечисления.
- → структурированные `VersionRange{Introduced, Fixed, IncludeFixed}`.
- Обязательный корпус тестов на реальных строках из дампа (много краевых случаев, шум).

### B2. Нормализация vendor/product

- Сопоставление свободного `vendor`/`name` с пакетными экосистемами и/или CPE-эвристиками.
- Начать с 1–2 экосистем (например OS-пакеты или конкретный язык), не «всё сразу».

### B3. Advisory-source БДУ в trivy-db

- Полноценные advisory с диапазонами версий по экосистемам.
- BDU-only записи как отдельные уязвимости (без CVE-алиаса).

### B4. Матчинг в trivy

- Интеграция источника в детектор соответствующей экосистемы.
- Оценка precision/recall против эталонного набора; контроль ложных срабатываний.

---

## Кросс-функциональные задачи

- **Обновление БД.** ФСТЭК публикует полный дамп → периодическая перекачка `vulxml.zip`
  и пересборка БД (cron / CI). Инкрементальность — по `last_upd_date`.
- **Кодировка.** Текущий дамп UTF-8; заложить проверку и, при необходимости, декодер
  windows-1251 (исторически ФСТЭК использовал его).
- **Синхронизация с upstream.** Регулярный rebase форков на релизы Trivy; минимизировать
  правки в общем коде, выносить логику БДУ в отдельные пакеты.
- **Лицензирование/дистрибуция.** Apache-2.0; решить, публиковать ли собранную БД БДУ как
  OCI-артефакт или собирать локально.
- **CI.** Сборка форка, юнит-тесты парсеров, e2e-скан тестового образа с проверкой полей БДУ.

## Ближайшие шаги

1. ✅ Скаффолд `cmd/bdu-import` — парсер `vulxml.xml → JSONL`, прогон на реальном дампе
   (89987 записей, ~8с).
2. ✅ Форк trivy-db, источник `pkg/vulnsrc/bdu` (`fstec-bdu`), bucket `vulnerability-detail`
   с ключом CVE. E2E на полном дампе: Update ~3с, Log4Shell → `BDU:2021-05969`.
   Ветка `feat/bdu-fstec` в `~/Documents/trivy-db`.
3. ✅ Форк trivy (ветка `feat/bdu-fstec`): `replace` на локальный trivy-db; `FillInfo`
   дотягивает `BDU:…` из детали `fstec-bdu` в `VendorIDs`; в табличном выводе под CVE
   показывается идентификатор БДУ. `VendorSeverity["fstec-bdu"]`/`CVSS["fstec-bdu"]`
   приходят из агрегата. Тесты: FillInfo (dbtest) + рендеринг. Сборка:
   `GOEXPERIMENT=jsonv2 go build ./cmd/rubezh`.
4. ✅ **Реальный E2E пройден** (демо): rubezh просканировал уязвимый `requirements.txt` и
   показал `BDU:…` под CVE (таблица) и в `VendorIDs` (JSON). Данные БДУ вживлялись в копию
   кеш-БД инъектором (`scratchpad/inject`), т.к. официальная trivy-db их не содержит.
5. ✅ **Production-сборка trivy-db с БДУ** — workflow `db-build.yml` в `dato-dev/trivy-db`
   на self-hosted раннере (РФ): vulxml→bdu.jsonl, `make db-fetch-* db-build`, `oras push`
   в `ghcr.io/dato-dev/trivy-db` (теги `2`/`latest`/дата). rubezh:
   `--db-repository ghcr.io/dato-dev/trivy-db`. Механизм проверен локально (ruby+fstec-bdu).
6. Стыковка с ksreport (чтение `VendorIDs`/`BDU:…` в PDF/XLSX).
7. **Ребрендинг `trivy → rubezh`** — частично сделано (см. задачу ниже).

## Задача: полный ребрендинг trivy → rubezh

**Сделано:** бинарник собирается как `rubezh`; корневая команда (`Use`, `Short`, `Long`,
`Example` в `pkg/commands/app.go`) переименована — usage/help показывают `rubezh`;
каталог `cmd/trivy` → `cmd/rubezh`; workflow'ы обновлены.

**Осталось (систематический прогон по форку trivy):**
- **Env-переменные** `TRIVY_*` → `RUBEZH_*` (префикс флагов, viper).
- **Конфиг-файл** `trivy.yaml` → `rubezh.yaml` (имя по умолчанию).
- **Кеш/пути** — дефолтный cache-dir (`~/.../trivy`), имя БД.
- **Примеры и тексты подкоманд** (`$ trivy image ...` в help каждой команды).
- **Version-принтер / имя приложения** (`Version: dev`, баннеры, User-Agent).
- **AVD/PrimaryURL** `avd.aquasec.com` — оставить или заменить на свой источник.
- **Module path** `github.com/aquasecurity/trivy` → `github.com/dato-dev/rubezh`
  (самое инвазивное: тысячи импортов; делать отдельным шагом, ломает rebase на upstream).
- **Плагины/докстринги/README** формально ссылаются на «Trivy».

> Ребрендинг конфликтует с rebase на upstream — выносить в отдельную ветку и делать
> осознанно. Атрибуция upstream Trivy (Apache-2.0) сохраняется.

### Известные ограничения (задел на потом)

- **Несколько записей БДУ на одну CVE:** сейчас в `vulnerability-detail` побеждает
  последняя (last-write-wins). При необходимости — агрегировать список BDU-ID.
- **Контракт JSON `bdu.Entry` дублируется** в `bdu-import` и в источнике trivy-db
  (`pkg/vulnsrc/bdu/types.go`). Следить за синхронностью полей.
- **Формат входа для trivy-db** — единый `bdu.jsonl` (не per-file, как в vuln-list).
