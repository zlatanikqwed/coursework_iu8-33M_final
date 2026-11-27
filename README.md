# АГЕНТ ДЛЯ РАССЛЕДОВАНИЯ ИНЦИДЕНТОВ

Автономный агент расследования инцидентов ИБ.

Каждая задача арены - это алерт и граф событий: хосты, процессы, пользователи, файлы, сетевые соединения. Граф скрыт за инструментами `get_entity`, `get_relation` и `search`. Агент за ограниченное число вызовов:

1. собирает улики;
2. решает, атака это (`malicious`) или легитимная активность (`benign`);
3. сдает отчет через `finish_investigation`. Для атаки отчет содержит артефакты реагирования (изолировать хост, сбросить учетку, удалить файл и т.д.), для легитимной активности - подтверждающие улики.

Оценка задачи равна **Q × E**: качество отчета, умноженное на эффективность по числу вызовов.

* Основная модель - **открытые веса `openai/gpt-oss-20b`**, запускается локально.
* Ответы не готовятся вручную. Память сценариев и политика отчета строятся автоматически из прошлых прогонов агента.
* Финальная версия набирает **24.2–24.9 из 40** на закрытой арене при E = 1, лучший прогон - 24.95.

Подробный анализ - в [`analysis/REPORT.md`](analysis/REPORT.md).

---

## Содержание

- [Как работает агент](#как-работает-агент)
- [Структура репозитория](#структура-репозитория)
- [Требования](#требования)
- [Установка](#установка)
- [Модели: что нужно поднять](#модели-что-нужно-поднять)
- [Переменные окружения](#переменные-окружения)
- [Запуск](#запуск)
- [Данные: архив прогонов](#данные-архив-прогонов)
- [Пересборка памяти и политики](#пересборка-памяти-и-политики)
- [Тесты и проверка кода](#тесты-и-проверка-кода)
- [Частые проблемы](#частые-проблемы)

---

## Как работает агент

```
алерт ─► 1. детерминированный сбор улик (≤10 вызовов, причинная цепочка триггера)
         │
         ▼
      2. состояние дела (CaseState) ─► LLM-шаги: решение + слепой аудит
         │                              └─ расхождение → арбитр (вторая модель)
         ▼
      3. проверки ответа: факты, семантика, поведение; санитизация и сверка артефактов
         │
         ▼
      4. финальный вердикт: правила по графу + судья (может только поднять benign → malicious)
         + метка из памяти сценариев
         │
         ▼
      5. отчет: доп. вызовы для уточнения → маппинг реагирования → дополнение отчета
         → ролевая политика → обученная политика → память сценариев
         │
         ▼
      finish_investigation   (при любой ошибке - детерминированный запасной отчет)
```

| Этап | Модули | Что делает |
|---|---|---|
| Сбор улик | `collection/` | Без LLM, по фиксированному плану: триггер, родитель, дети, сессия входа, файлы, сеть. Бюджет - 10 вызовов. |
| Граф | `graph/` | `ObservedGraph` хранит все увиденное. `roles.py` присваивает сущностям роли: `trigger_host`, `staged_payload`, `persistence`… |
| Расследование | `investigation/` | Цикл шагов LLM (`task.py`), ревью решения (`reviews.py`), сборка отчета (`finish.py`), промпты. |
| Анализ угроз | `threat/` | Признаки техник, криминалистические находки, «жесткие» находки, которые переворачивают benign → malicious, подтверждение улик. |
| Вердикт | `verdict/` | Правила по графу (`graph_rules.py`) и сигналы атаки. Судья (`llm/graph_judge.py`) работает в режиме `assist`. |
| Отчет | `report/` | Маппинг реагирования, ролевая политика, **обученная политика** «роль\|вид артефакта» (`learned_policy.py`). |
| Память | `knowledge_base/` | Память сценариев: сигнатура триггера → метка и лучший известный отчет. |
| Офлайн | `offline/` + `tools/` | Разбор траекторий и PDF страниц прогонов, сборка памяти, обучение политики. |

Подробнее о решениях и о том, что они дали в баллах, - в [`analysis/REPORT.md`](analysis/REPORT.md).

## Структура репозитория

```
.
├── src/
│   ├── bluesec_agent/        # агент
│   │   ├── cli.py            #   точка входа `bluesec-agent`
│   │   ├── config.py         #   все настройки (pydantic-settings, читает .env)
│   │   ├── agent.py          #   цикл по задачам, запасной финиш, сохранение траекторий
│   │   ├── collection/  graph/  investigation/  threat/  verdict/
│   │   ├── report/  knowledge_base/  llm/
│   │   └── offline/          #   общий код офлайн-инструментов
│   └── bluesec1_client/      # SDK организаторов для gRPC-арены
├── proto/                    # .proto арены (для tools/generate_remote_proto.py)
├── data/kb/                  # память сценариев и веса политики
├── tools/                    # сборка памяти, обучение политики, загрузка данных, цикл практики
├── analysis/                 # REPORT.md, make_figures.py, графики
├── tests/                    # pytest; e2e-тест на записанных задачах с фейковыми моделями
├── .env.example
├── pyproject.toml
└── requirements.txt / requirements-dev.txt
```

## Требования

* **Python 3.11+.** Финальные прогоны делались на 3.14 (Windows).
* **[uv](https://docs.astral.sh/uv/)** (рекомендуется) или pip.
* **Сервер для локальной модели** с OpenAI-совместимым API: [LM Studio](https://lmstudio.ai/) или [vLLM](https://docs.vllm.ai/). Нужна GPU примерно с 16 ГБ видеопамяти под `gpt-oss-20b` (MXFP4).
* **Ключ NVIDIA API** ([build.nvidia.com](https://build.nvidia.com/)) для арбитра и судьи. Обе роли выполняет открытая модель `nvidia/nemotron-3-ultra-550b-a55b`. Без ключа агент работает, но без арбитра и судьи.
* **Ключ DeepSeek API** ([platform.deepseek.com](https://platform.deepseek.com/)) для `deepseek-v4-flash`. Эта модель предлагает новые варианты отчета, когда память работает в режиме исследования. Так собиралась память `data/kb/kb.json`: исследовательские прогоны.
* **Токен арены** с bluesec.team.

## Установка

```bash
git clone <repo> bluesec-agent && cd bluesec-agent

# вариант 1: uv (ставит зависимости из pyproject.toml в .venv)
uv sync                       # + `uv sync --extra analysis` для офлайн-инструментов и графиков

# вариант 2: pip
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt && pip install -e . --no-deps
pip install -r requirements-dev.txt                    # тесты, офлайн-инструменты, графики

cp .env.example .env          # и заполнить <...>
```

## Модели: что нужно поднять

| Роль | Модель | Где | Обязательна |
|---|---|---|---|
| Основная (все шаги расследования) | `openai/gpt-oss-20b` | локально: LM Studio или vLLM | да |
| Арбитр (спор решения и слепого аудита) | `nvidia/nemotron-3-ultra-550b-a55b` | NVIDIA API | нет, но улучшает вердикт |
| Судья по графу (`assist`) | та же Nemotron | NVIDIA API | нет; без `LLM_JUDGE_MODEL` судья выключен |
| Предлагающая отчеты при исследовании памяти (`BLUESEC_AGENT_KB_PROPOSER=alt`) | `deepseek-v4-flash` | DeepSeek API | для пополнения памяти |

Все модели - открытые веса.

**LM Studio.** Скачать `openai/gpt-oss-20b`, во вкладке Developer запустить сервер. По умолчанию он слушает `http://localhost:1234/v1`, что совпадает с `.env.example`. Контекст - не меньше 16k.

**vLLM:**

```bash
pip install vllm
vllm serve openai/gpt-oss-20b --port 1234 --max-model-len 32768
# в .env: LLM_BASE_URL=http://localhost:1234/v1, LLM_DEFAULT_MODEL=openai/gpt-oss-20b
```

Проверить, что модель отвечает:

```bash
curl http://localhost:1234/v1/models
```

## Переменные окружения

Все переменные читаются из `.env` в корне репозитория (шаблон - `.env.example`). Переменные окружения процесса имеют приоритет над `.env`. Значения по умолчанию в коде совпадают с финальной конфигурацией, поэтому задавать нужно в основном адреса, ключи и пути.

**Арена**

| Переменная | По умолчанию | Описание |
|---|---|---|
| `SCENARIO_RUNTIME_TOKEN` | - (обязательна) | токен арены |
| `SCENARIO_RUNTIME_ENDPOINT` | `127.0.0.1:50051` | адрес арены, для соревнования `bluesec.team:443` |
| `SCENARIO_RUNTIME_ARENA` | открытая по умолчанию | `practice` или `graded`; можно переопределить флагом `--arena` |
| `SCENARIO_RUNTIME_VERIFY_TLS` | `true` | проверка TLS |
| `GRPC_DNS_RESOLVER` | - | `native`, если gRPC не резолвит адрес (Windows) |
| `AGENT_NAME`, `REMOTE_RUN_LABEL` | `bluesec-agent` | подпись прогона на сайте |

**Основная модель**

| Переменная | По умолчанию | Описание |
|---|---|---|
| `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_DEFAULT_MODEL` | - (обязательны) | OpenAI-совместимый сервер. Для локального сервера ключ любой |
| `LLM_EXTRA_BODY` | пусто | JSON, добавляемый в каждый запрос; финальный: `{"temperature":0,"seed":42}` |
| `LLM_TIMEOUT_SECONDS` | `120` | для локальной 20B лучше `600` |
| `LLM_MAX_COMPLETION_TOKENS` | `8192` | |
| `LLM_MAX_STEP_RETRIES`, `LLM_HTTP_RETRIES` | `3`, `3` | повторы при невалидном JSON и при сетевых ошибках |
| `LLM_MIN_INTERVAL_SECONDS` | `0` | пауза между запросами (финальная - `2`) |
| `LLM_RESPONSE_MODE` | `schema` | `schema`, `json_object` или `text` |
| `LLM_DISABLE_THINKING`, `LLM_INLINE_SCHEMA_REFS` | `false`, `true` | |

**Арбитр** (`LLM_ARBITER_*`)

* `LLM_ARBITER_BASE_URL`, `LLM_ARBITER_API_KEY`, `LLM_ARBITER_MODEL` - пусто означает, что арбитр выключен.
* `LLM_ARBITER_EXTRA_BODY` - финальное значение `{"temperature":0}`.
* `LLM_ARBITER_DEADLINE_SECONDS` - таймаут, финальное значение `120`.
* Остальные `LLM_ARBITER_*` аналогичны параметрам основной модели.

**Судья по графу**

| Переменная | По умолчанию | Описание |
|---|---|---|
| `BLUESEC_AGENT_JUDGE_MODE` | `assist` | `off`, `assist` (может только поднять benign → malicious) или `primary` |
| `LLM_JUDGE_BASE_URL`, `LLM_JUDGE_API_KEY`, `LLM_JUDGE_MODEL` | пусто | без модели судья выключен |
| `LLM_JUDGE_THRESHOLD` | `0.8` | порог p(malicious) |
| `LLM_JUDGE_SAMPLES`, `LLM_JUDGE_TEMPERATURE`, `LLM_JUDGE_EXTRA_BODY`, `LLM_JUDGE_DEADLINE_SECONDS`, `LLM_JUDGE_JSON_MODE` | `1`, `1.0`, -, `240`, `false` | |

**Альтернативная модель** (`LLM_ALT_*`)

* `LLM_ALT_BASE_URL`, `LLM_ALT_API_KEY`, `LLM_ALT_MODEL`, `LLM_ALT_RESPONSE_MODE` (`json_object`).
* Финальное значение: `LLM_ALT_BASE_URL=https://api.deepseek.com/v1`, `LLM_ALT_MODEL=deepseek-v4-flash`, `LLM_ALT_RESPONSE_MODE=json_object`.
* Вызывается только при `BLUESEC_AGENT_KB_EXPLORE=true` и `BLUESEC_AGENT_KB_PROPOSER=alt`. В этом режиме на сценарии, уже записанном в память, агент сдает вариант отчета, предложенный моделью. Так память узнает, какие артефакты повышают Q.

**Память и политика отчета**

| Переменная | По умолчанию | Описание |
|---|---|---|
| `BLUESEC_AGENT_KB_FILE` | пусто | файл памяти сценариев. **Пусто - прогон без памяти** |
| `BLUESEC_AGENT_REPORT_POLICY` | пусто | веса обученной политики отчета |
| `BLUESEC_AGENT_KB_EXPLORE`, `BLUESEC_AGENT_KB_BENIGN_EXPLORE` | `false` | пробовать новые отчеты на известных сценариях (только практика) |
| `BLUESEC_AGENT_KB_PROPOSER` | `off` | `alt` или `arbiter`: какая модель предлагает варианты отчета |
| `BLUESEC_AGENT_POLICY_LLM` | `off` | доработка отчета политики LLM-моделью (экспериментально) |

Пути в `.env.example` относительные, поэтому агент нужно запускать из корня репозитория:

* закрытая арена: `data/kb/kb.json` и `data/kb/report_policy.json`;
* практика: `data/kb/kb_practice.json` и `data/kb/report_policy_practice.json`.

**Расследование** (менять не нужно; значения - финальная конфигурация)

* `BLUESEC_AGENT_MAX_STEPS=26`
* `BLUESEC_AGENT_HARVEST_BUDGET=10`
* `BLUESEC_AGENT_CONTEXT_CHARS=12000`
* `BLUESEC_AGENT_KEEP_RECENT_RESULTS=6`
* `BLUESEC_AGENT_MAX_SAME_RELATION=8`
* `BLUESEC_AGENT_MAX_STALE_STEPS=6`
* `BLUESEC_AGENT_MIN_ENTITIES_BEFORE_BENIGN=2`
* `BLUESEC_AGENT_ENOUGH_TO_DECIDE=14`
* `BLUESEC_AGENT_RESPONSE_TIER=1`
* `BLUESEC_AGENT_SCOPE_CALLS=3`
* `BLUESEC_AGENT_BENIGN_MAX_EVIDENCE=3`
* `BLUESEC_AGENT_HARD_FINDING_CODES` - коды находок, переворачивающих benign → malicious.
* `BLUESEC_AGENT_TRAJECTORY_DIR` - куда сохранять траектории, по умолчанию `runs`.



## Запуск

Перед запуском:

* модель запущена (`curl $LLM_BASE_URL/models` отвечает);
* `.env` заполнен;
* текущая папка - корень репозитория.

```bash
# закрытая арена, финальная конфигурация (память + политика + арбитр + судья)
uv run bluesec-agent --arena graded

# практика
BLUESEC_AGENT_KB_FILE=data/kb/kb_practice.json \
BLUESEC_AGENT_REPORT_POLICY=data/kb/report_policy_practice.json \
uv run bluesec-agent --arena practice

# без памяти сценариев (только общие правила и обученная политика)
BLUESEC_AGENT_KB_FILE= uv run bluesec-agent --arena graded

# исследовательский прогон для пополнения памяти: DeepSeek предлагает новые варианты отчетов
BLUESEC_AGENT_KB_EXPLORE=true BLUESEC_AGENT_KB_PROPOSER=alt uv run bluesec-agent --arena graded
# затем пересобрать память с новыми страницами прогонов (раздел «Пересборка памяти и политики»)
```

Исследовательский прогон сознательно жертвует баллами на известных сценариях ради новой информации. Для итогового прогона исследование выключено.

**Цикл практики** (обновляет память по новым прогонам; Windows):

```powershell
powershell -ExecutionPolicy Bypass -File tools\practice_loop.ps1 -Rounds 3            # только память
powershell -ExecutionPolicy Bypass -File tools\practice_loop.ps1 -Rounds 3 -Explore   # + исследование отчетов, нужен LLM_ALT_*
```

## Данные: архив прогонов

**Для запуска агента архив не нужен**: память и веса политики уже лежат в `data/kb/`. Архив нужен, чтобы пересобрать их, запустить офлайн-инструменты и перестроить графики анализа.

Архив `bluesec-agent-data.zip` (~85 МБ).

## Пересборка памяти и политики

```bash
uv sync --extra analysis     # pypdf, pandas, matplotlib

# память сценариев: закрытая арена (Q из PDF) и практика (Q из траекторий)
uv run python tools/build_memory.py "data/runs/*" --scores "data/run_pages/*.pdf" --out data/kb/kb.json
uv run python tools/build_memory.py "data/runs/*" --practice --census 0 --out data/kb/kb_practice.json

# обученная политика отчета; печатает leave-template-out метрики
uv run python tools/train_report_policy.py "data/runs/*" --scores "data/run_pages/*.pdf" --out data/kb/report_policy.json
uv run python tools/train_report_policy.py "data/runs/*" --practice --out data/kb/report_policy_practice.json

# журнал того, что дало исследование отчетов в прогоне
uv run python tools/explore_journal.py runs/<папка прогона> --practice --kb data/kb/kb_practice.json

# графики и числа для analysis/REPORT.md
uv run python analysis/make_figures.py
```


## Тесты и проверка кода

```bash
uv run pytest            # ~50 тестов, около 2 с, без сети и без GPU
uv run ruff check . && uv run ruff format --check .
```

* `tests/test_agent_end_to_end.py` прогоняет весь конвейер на трех записанных задачах арены (`tests/fixtures/worlds.json`) с детерминированными фейковыми моделями. Проверяется:
  * каждая задача закрыта ровно одним отчетом;
  * траектория сохраняется;
  * при отказе модели агент не обрывает задачу, а сдает запасной отчет.
* Остальные тесты покрывают конфигурацию, офлайн-разбор траекторий и PDF, политику отчета, сигналы атаки, LLM-клиент и протокол арены.

