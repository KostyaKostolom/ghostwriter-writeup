# Мега-подробный райтап: Ghostwriter (Shellmates BSides CTF)

**Итоговый флаг:**

```
shellmates{GH0STWR1T3R_SA1D_Y0UR_D0CUM3NTS_W3R3_C0NF1D3NT1AL}
```

Расшифровка флага: «Ghostwriter said your documents were confidential» — ирония в том, что документ с грифом confidential всё-таки утёк.

## 1. Введение: что за таск и что дано

Нам выдан архив `dist.zip` с приложением Ghostwriter — внутренним документо-воркспейсом CTF-команды Shellmates Club. Сервис умеет:

- хранить презентации ODP/PPTX;
- раздавать права (private / workspace / restricted);
- конвертировать ODP ↔ PPTX через фонового воркера;
- вести ленту активности и объявлений.

Стек: Python 3.12 + Flask 3.1.2 + Gunicorn 23.0.0 + SQLite, без сторонних библиотек для парсинга документов (весь парсинг ZIP/XML/ODP/PPTX написан вручную в `app/docpkg/`).

Внутри контейнера на старте:

- приложение монтируется read-only;
- writable только `/srv/ghostwriter` (БД и storage документов) и `/srv/worker` (ресурсная песочница конвертера);
- флаг читается из `/flag.txt` (или `/app/flag.txt`), кладётся в `config.COPY_WATERMARK`.

## 2. Первичный рекон (распаковка и структура)

### 2.1. Распаковка

```bash
mkdir disttask
mv dist.zip disttask/
cd disttask
unzip dist.zip
```

Получили директорию `ghostwriter/`:

```
app/                # Flask-приложение
Dockerfile
entrypoint.sh
gunicorn.conf.py
requirements.txt
```

### 2.2. Dockerfile и окружение

**Dockerfile:**

- `python:3.12-slim`;
- создаётся пользователь `ghostwriter`;
- код в `/app` — `root:root`, `a+rX,go-w` (read-only);
- writable только:
  - `/srv/ghostwriter/data`
  - `/srv/ghostwriter/storage`
  - `/srv/worker`
- `ENTRYPOINT ["/app/entrypoint.sh"]`.

**entrypoint.sh:**

```sh
if [ -z "${GW_SECRET_KEY:-}" ]; then
    GW_SECRET_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    export GW_SECRET_KEY
fi
exec gunicorn --config /app/gunicorn.conf.py app:app
```

То есть секрет Flask генерируется при каждом запуске контейнера; сессии разных инстансов несовместимы.

**gunicorn.conf.py:**

- `workers = 1`, `worker_class = "gthread"`, `threads = 8` — один процесс, в нём же крутится поток воркера конвертации.
- Примечательный комментарий к `access_log_format`:

  > «User-Agent и Referer логируются, чтобы скриптовый трафик можно было атрибутировать постфактум. Без них access log ничего не говорит о том, кто сделал запрос.»

  Это явный намёк на автоматизацию/скриптинг.

### 2.3. Структура app/

```
api/          # JSON API (documents, conversions, artifacts, workspace, params)
auth.py
config.py
db.py
docpkg/       # ручной парсер ODP/PPTX (zipsafe, xmlsafe, odp, pptx, media, limits, model)
ids.py
__init__.py
models.py
preview.py
seed.py
services/
static/
storage.py
templates/
views/pages.py
worker/       # namespace.py, resolver.py, runner.py
```

## 3. Глубокий статический анализ

### 3.1. Где реально лежит флаг

В `config.py`:

```python
def _watermark(env_name: str, filename: str, fallback: str) -> str:
    value = os.environ.get(env_name)
    if value:
        return value.strip()
    for candidate in (Path("/") / filename, Path(__file__).resolve().parent.parent / filename):
        try:
            text = candidate.read_text().strip()
        except OSError:
            continue
        if text:
            return text
    return fallback

COPY_WATERMARK = _watermark("GW_FLAG", "flag.txt", "GW-WATERMARK-UNSET-LOCAL-BUILD")
```

Флаг читается из `GW_FLAG` или `/flag.txt` / `/app/flag.txt` и попадает в `config.COPY_WATERMARK`.

Далее `grep -rn "COPY_WATERMARK" .` показал:

```
./config.py:60:COPY_WATERMARK = _watermark(...)
./seed.py:286:   f"Copy watermark: {config.COPY_WATERMARK}",
```

Смотрим `seed.py` (функция `_bureau_closed_session`): последний слайд презентации «Bureau closed session»:

```python
Slide(
    title="Document control",
    bullets=[
        "Classification: bureau only, sharing disabled in Ghostwriter",
        f"Copy watermark: {config.COPY_WATERMARK}",
        "Delete your local copy after the meeting",
    ],
    notes="The watermark tells us which copy leaked, if one does.",
)
```

**Вывод 1:** настоящий флаг находится внутри restricted-документа Сары `bureau-closed-session.odp` на 6-м слайде. Задача сводится к тому, чтобы прочитать этот документ или его производную.

### 3.2. Сид: пользователи, документы, джобы

`seed.py` создаёт workspace `ws_shellmates`, пользователей:

- `usr_yacine` — `yacine.b@shellmates.club` (демо-аккаунт, роль member);
- `usr_sarah` — `s.meziane@shellmates.club` (president, владелец restricted-документа);
- `usr_nadir`, `usr_lina`.

Пароли:

```python
secret = config.DEMO_PASSWORD if user["email"] == EVALUATION_EMAIL else secrets.token_urlsafe(24)
```

Только у демо-пользователя (`yacine.b@shellmates.club`) пароль = `config.DEMO_PASSWORD`, который по умолчанию:

```python
DEMO_PASSWORD = os.environ.get("GW_DEMO_PASSWORD", "ghostwriter")
```

Этот же email и пароль выводятся прямо на странице `/login` (`templates/login.html`: `<input ... value="{{ demo_password }}">` и подсказка `<code>{{ demo_email }}</code>`, password `<code>{{ demo_password }}</code>`).

Документы:

```python
DOCUMENTS = [
    ("usr_yacine", "getting-started.odp", ..., "private", _getting_started, 9.0),
    ("usr_yacine", "product-roadmap.pptx", ..., "private", _season_plan, 6.0),
    ("usr_yacine", "media-showcase.odp", ..., "private", _media_showcase, 4.0),
    ("usr_nadir", "quarterly-review.odp", ..., "workspace", _season_review, 3.0),
    ("usr_sarah", "bureau-closed-session.odp", "Bureau closed session", "restricted", _bureau_closed_session, 1.0),
]
```

При сидировании также:

- создаются `document_shares`: `quarterly-review.odp` расшарен с `usr_yacine` на `convert`;
- создаются `announcements`, одна из которых содержит `{doc_id}` restricted-документа (заполняется динамически);
- создаются записи в `activity`;
- создаются два `conversion_jobs` в статусе `queued`:
  - `usr_yacine` конвертирует `media-showcase.odp` → pptx;
  - `usr_sarah` конвертирует `bureau-closed-session.odp` → pptx.

Воркер на старте подхватывает их и обрабатывает, записывая в лог строки вида:

```
... job=job_... claimed requester=... source=bureau-closed-session.odp odp->pptx
... job=job_... succeeded embedded=...
```

### 3.3. Права доступа и утечка doc_id Сары

В `models.py`:

```python
def permissions_for(conn, user, doc) -> set[str]:
    if doc["workspace_id"] != user["workspace_id"]:
        return set()
    if doc["owner_id"] == user["id"]:
        return {"view", "download", "convert", "manage"}
    if doc["visibility"] == "restricted":
        # Restricted documents stay with their owner...
        return set()
    granted = set()
    if doc["visibility"] == "workspace":
        granted |= {"view", "download", "convert"}
    share = share_for(conn, doc["id"], user["id"])
    if share is not None:
        granted |= IMPLIED.get(share["permission"], set())
    return granted

def shareable(doc):
    return doc["visibility"] != "restricted"
```

То есть для restricted-документа не-владельцу не выдаётся ничего, шаринг запрещён. Прямые обращения к `/api/documents/<id>`, `/content`, `/outline` блокируются в `api/documents.py:load()`:

```python
permissions = models.permissions_for(conn, user, doc)
if not permissions: return 403 document_forbidden
if needed not in permissions: return 403 ...
```

Но! В `models.py` есть функция:

```python
def documents_restricted_elsewhere(conn, user):
    """Restricted documents in the workspace that this member cannot open. ...
    Only the title, owner and dates are listed; the document itself stays closed."""
    return conn.execute("""
        SELECT d.*, u.display_name AS owner_name
        FROM documents d JOIN users u ON u.id = d.owner_id
        WHERE d.workspace_id = ? AND d.visibility = 'restricted' AND d.owner_id != ?
        ORDER BY d.modified_at DESC
    """, (user["workspace_id"], user["id"])).fetchall()
```

Она выбирает `d.*`, то есть содержит полный id документа. А в `views/pages.py:99` эта функция передаётся в шаблон `documents.html` как `locked=...`. В `templates/documents.html:80-89` цикл по `locked` явно рендерит ID:

```html
{% for doc in locked %}
<tr class="muted">
  <td>{{ doc.title }}
      <div class="muted mono" style="font-size:10px">{{ doc.id }}</div></td>
  ...
```

**Вывод 2:** любой участник workspace (например, Yacine) при открытии `/documents` видит ID restricted-документа Сары в блоке «Closed to you». На первом инстансе это был `doc_9bjyygy2xixi`.

### 3.4. Почему прямое скачивание/конвертация не работают

В `api/conversions.py`:

```python
@bp.post("")
@api_login_required
def create_job():
    ...
    job = conversions.request(conn, user, document_id, target_format)
```

`conversions.request` проверяет `permissions_for` (иначе 403 `document_forbidden`). Значит, запросить конверсию restricted-документа напрямую нельзя.

Но при проверке кода `api/conversions.py` бросается в глаза асимметрия:

```python
@bp.get("/<job_id>")
def get_job(job_id):
    job = models.job(conn, job_id)
    if job is None or job["requester_id"] != user["id"]:
        return api_error("job_not_found", ..., 404)

@bp.get("/<job_id>/result")
def job_result(job_id):
    job = models.job(conn, job_id)
    if job is None or job["workspace_id"] != user["workspace_id"]:
        return api_error("job_not_found", ..., 404)
    rows = models.artifacts_for_job(conn, job_id)
    ...
    return Response(payload, ...)
```

В `job_result` проверяется только `workspace_id`, но не `requester_id`! Любой пользователь того же workspace, знающий `job_id`, может скачать результат чужой конверсии. Это классический IDOR.

**Вывод 3:** если мы найдём `job_id` конверсии Сары (`bureau-closed-session.odp` → pptx), мы сможем скачать её `bureau-closed-session.pptx` через `/api/conversions/<job_id>/result`.

### 3.5. Как утащить job_id — path traversal в резолвере воркера

`job_id` генерируется случайно (`ids.job_id()` через `secrets.choice`), угадать нельзя. Но воркер пишет лог `/srv/worker/var/log/conversion.log`, в котором фиксирует `job=... claimed ... source=bureau-closed-session.odp`.

Смотрим `worker/resolver.py`. Резолвер получает ссылки на медиа из `deck.resources` (это ссылки из XML пакета ODP/PPTX).

```python
def _ref_parts(ref):
    parsed = urlparse(ref)
    ...
    raw = parsed.path if parsed.scheme == "file" else ref
    raw = unquote(raw).replace("\\", "/")
    ...
    absolute = raw.startswith("/")
    return [c for c in raw.split("/") if c not in ("", ".")], absolute

def _walk(root, start, parts):
    cursor = list(start)
    for chunk in parts:
        if chunk == "..":
            if cursor: cursor.pop()
            continue
        cursor.append(chunk)
    return root.joinpath(*cursor)

def resolve(ref, package_dir, worker_root):
    parts, absolute = _ref_parts(ref)
    root = worker_root.resolve()
    package = package_dir.resolve()
    package_start = list(package.relative_to(root).parts)
    if absolute:
        candidate = _walk(root, [], parts)
    else:
        candidate = _walk(root, package_start, parts)
    resolved = candidate.resolve()
    ...
    if not resolved.is_file(): raise ResourceError("missing_resource")
    return resolved, resolution
```

Ключевой момент: если ссылка абсолютная (начинается с `/`), резолвер стартует от `worker_root` (`/srv/worker`) и просто добавляет сегменты. Никакой проверки, что итог лежит внутри `package_dir`, нет; ограничение только «не выйти выше `/srv/worker`». Абсолютный путь `/var/log/conversion.log` превращается в `/srv/worker/var/log/conversion.log`. Файл существует и является `is_file()`.

Затем `classify()`:

```python
def classify(path, kind):
    media_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    ...
    return media_type, f"unrecognised media type for {kind}, preserved without transcoding"
```

То есть `conversion.log` (text/plain или octet-stream) не блокируется, а помечается warning'ом и «сохраняется без транскодирования».

В `worker/runner.py` в `_render_pptx`:

```python
for resource in resolved:
    name = _safe_media_name(resource.path, used)
    part = f"ppt/media/{name}"
    ...
    embedded.append(EmbeddedResource(..., payload=resource.path.read_bytes(), ...))
return pptx.build(deck, embedded), mapping
```

То есть содержимое `conversion.log` попадёт в выходной PPTX как `ppt/media/conversion.log`.

**Вывод 4:** достаточно взять свой ODP-пакет (например, `media-showcase.odp`), подменить в `content.xml` ссылку на медиа на `/var/log/conversion.log`, загрузить, сконвертировать в PPTX и достать из результата лог с `job_id`.

## 4. Практическая эксплуатация (первый инстанс)

### 4.1. Вход под демо-пользователем

Зная `seed.py` и `templates/login.html`:

- email: `yacine.b@shellmates.club`
- пароль: `ghostwriter`

Логинимся через `/session` (форма логина). В правом верхнем углу появляется «Yacine Boukhalfa».

### 4.2. Получение doc_id Сары

Открываем `/documents` (или делаем curl с cookie). В блоке «Closed to you» рендерится строка:

- Bureau closed session
- мелким шрифтом: `doc_9bjyygy2xixi` (на первом инстансе; на новом сгенерировался другой).

Это `doc_id` restricted-документа.

### 4.3. Проверка прямого обхода и чтение стеганографической подсказки

Пробуем `POST /api/conversions` с этим `document_id` и `target_format: "pptx"` (через DevTools Console fetch):

```js
fetch('/api/conversions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ document_id: 'doc_...', target_format: 'pptx' })
}).then(r => r.text()).then(t => console.log(t))
```

Получаем 403 и тело:

```
{"error":{"code":"document_forbidden","message":"you do not have convert permission on doc_9bjyygy2xixi\udb40\udc73\udb40\udc68\udb40\udc65...\udb40\udc7d"}}
```

В конце сообщения — невидимые Unicode Tag characters (U+E0000–U+E007F), закодированные как surrogate pairs в JSON.

Декодируем в JS:

```js
const text = `...полный текст ответа...`;
const tag = [...text].filter(c => {
  const cp = c.codePointAt(0);
  return cp >= 0xE0000 && cp <= 0xE007F;
});
console.log(tag.map(c => String.fromCodePoint(c.codePointAt(0) - 0xE0000)).join(''));
```

Получаем:

```
shellmates{4p1_3rr0r_d3t41l_r34d_wh0l3s4l3}
```

Это читается как `api_error_detail_read_wholesale` — то есть «детали ошибки API читаются целиком». Это подсказка / название уязвимости, а не финальный флаг (платформа его не принимает). Намёк: ищите утечки через сообщения/детали/логи.

### 4.4. Подтверждение существования артефакта Сары

Через `/api/workspace/activity` видим:

```json
{"action":"artifact.registered","actor":"svc_gw-conv-01","target":"bureau-closed-session.pptx"}
```

Значит, сидированная конверсия Сары уже прошла, артефакт `bureau-closed-session.pptx` существует. Нам нужен только её `job_id`.

### 4.5. Сборка leak.odp

Берём свой документ `media-showcase.odp` (владелец Yacine, private — доступен на скачивание). В его `content.xml` есть ссылка на медиа:

```xml
... /engine/media/stock-chime.wav ...
```

Заменяем её на абсолютный путь:

```
/var/log/conversion.log
```

> **Примечание:** исходный материал обрывается на этом шаге — дальнейшие шаги сборки `leak.odp`, загрузки, конвертации и извлечения `job_id` из полученного `conversion.log` в источнике не описаны и здесь не домысливались.
