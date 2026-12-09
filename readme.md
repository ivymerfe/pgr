# pgr

Захват и воспроизведение нагрузки на PostgreSQL.

БАЗУ ОТКАТЫВАЕМ САМИ ТАКОЙ ФУНКЦИИ НЕТ !!!!

## Идея

1. Расширение внутри сервера перехватывает сообщения клиентов (simple query, Parse, Bind, Execute, Close, Sync) вместе с параметрами и временем выполнения и пишет их в сжатый файл захвата.
2. В момент старта захвата фиксируется LSN журнала WAL. Базу откатывают до него (физическая копия + PITR), и состояние совпадает с началом захвата.
3. Для клиентов, подключенных до захвата, сохраняется состояние сессии: GUC, подготовленные утверждения, временные таблицы.
4. Значения `now()` и подобных функций можно записать и подставить при воспроизведении.
5. Программа `pgr replay` создает по соединению на каждого клиента и повторяет команды с исходными паузами.

## Содержание

- [Сборка и установка](#сборка-и-установка)
- [Пример](#пример)
- [Функции расширения](#функции-расширения)
- [Функции программы](#функции-программы)
- [Форматы файлов](#форматы-файлов)
- [Тесты](#тесты)

## Сборка и установка

Нужны [meson](https://mesonbuild.com/), [rust](https://rust-lang.org/tools/install/) и PostgreSQL 18, собранный с патчами из `patches/`:

Расширение

```bash
meson setup extension/build
meson install -C extension/build
```

Путь к pg_config можно указать так

```bash
meson setup extension/build -Dpg_config=/path/to/pg_config
```

Программа (соберется в ./target/release/pgr)

```bash
cargo build --release
```

Прописываем в postgresql.conf (после этого нужен перезапуск) и создаем расширение:

```
shared_preload_libraries = 'pgr'
```

```sql
CREATE EXTENSION pgr;
```

## Пример

```sql
SELECT pgr.capture_start();
-- нагрузка
SELECT pgr.capture_stop();
```

```bash
pgr lsn {data}/pgr/captures/1.pr   # читает lsn, базу откатываем сами
pgr replay {data}/pgr/captures/1.pr -h 127.0.0.1 -p 5432 -d test -u postgres
```

Файлы создаются в `{data}/pgr/`.

## Функции расширения

- `pgr.capture_start(reset_stats=false, record_spoof=false) -> id`

Начинает запись запросов в `{data}/pgr/captures/{id}.pr`. `reset_stats` сбрасывает счетчики, `record_spoof` записывает значения функций времени в `{data}/pgr/spoofs/{id}.pss`.

- `pgr.capture_stop()`

Останавливает запись.

- `pgr.timings_start() -> id` / `pgr.timings_stop()`

Запись времени событий клиентов воспроизведения в `{data}/pgr/timings/{id}.ptm` (нужна для `compare`).

- `pgr.trace_start() -> id` / `pgr.trace_stop()`

Запись длительностей этапов (разбор, планирование, запуск, выполнение, коммит) клиентов воспроизведения в `{data}/pgr/traces/{id}.ptr` (нужна для `analyze`).

- `pgr.spoof_record_start(name)` / `pgr.spoof_record_stop()`

Ручная запись значений функций времени в `{data}/pgr/spoofs/{name}.pss`, независимо от захвата.

- `pgr.spoof_replay_start(name)` / `pgr.spoof_replay_stop()`

Включает подстановку записанных значений для клиентов воспроизведения. `pgr replay` вызывает их сам, если захват был сделан с `record_spoof`.

- `pgr.stats_get(reset = false) -> (statements, commits, rollbacks, failed_commits)`

Счетчики по захваченным клиентам или клиентам воспроизведения.

- `pgr.session_dump(p_dir text, p_file text) -> int`

Сохраняет состояние сессии в `{data}/pgr/sessions/{p_dir}/{p_file}`. Возвращает 1 при успехе, 0 при ошибке.

- `pgr.session_load(p_dir text, p_file text) -> int`

Восстанавливает состояние сессии из файла. Возвращает 1 при успехе, 0 при ошибке.

- `pgr.enable_debug_sessions(enabled boolean)`

Включает запись состояния сессии при отключении клиента (для проверки корректности воспроизведения).

## Функции программы

- `replay <capture>`

Воспроизведение.

| Опция           | По умолчанию | Описание                             |
| --------------- | ------------ | ------------------------------------ |
| `-h, --host`    | 127.0.0.1    | Адрес сервера                        |
| `-p, --port`    | 5432         | Порт                                 |
| `-d, --dbname`  | postgres     | База данных                          |
| `-u, --user`    | $USER        | Пользователь                         |
| `-P, --pass`    | -            | Пароль                               |
| `-s, --speed`   | 1.0          | делит время ожидания клиента         |
| `-l, --latency` | 3            | вычитается из времени ожидания (мс)  |
| `-t, --threads` | 4            | Число потоков, управляющих клиентами |

Поддерживаются аутентификация trust, password и md5.

- `lsn <capture>`

Читает точку синхронизации WAL.

- `ts <capture>`

Читает время начала захвата.

- `compare -c <capture> -t <timings>`

Сравнивает время команд в захвате и при воспроизведении.

- `dump <file> [-o output]`

Преобразует файл расширения (`.pr`, `.ptr`, `.ptm`, `.pgs`) в читаемый вид.

- `analyze -c <capture> -t <trace> [-o folder]` и `view [folder]`

Объединяют захват с трассой этапов и открывают просмотр результатов в браузере (по умолчанию 127.0.0.1:3232).

## Форматы файлов

| Расширение | Содержимое                                         |
| ---------- | -------------------------------------------------- |
| `.pr`      | захват запросов (zstd)                             |
| `.pgs`     | состояние сессии                                   |
| `.pss`     | значения функций времени                           |
| `.ptm`     | события времени воспроизведения                    |
| `.ptr`     | длительности этапов выполнения при воспроизведении |

## Тесты

Перед запуском поменять пути к data и к исполняемым файлам в `tests/base.py`. Нужен python-пакет `zstandard`.

Для `tests/roznica.py` указать путь к jar (`tests/bench.jar`).

```bash
python3 -m tests.pgbench
python3 -m tests.pgbench_spoof
python3 -m tests.roz_1c2s
python3 -m tests.roz_5c20s
python3 -m tests.roz_10c6s
```
