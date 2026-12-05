# Сценарий 01 — базовая инъекция

Самый простой рабочий случай: берём долгоживущий динамический процесс, внедряем в него
payload-библиотеку и убеждаемся, что её `constructor` отработал внутри цели.

## Что демонстрируется

- Полный конвейер инъекции: `seize` → поиск `dlopen` в libc цели → шеллкод → удалённый
  `mmap(PROT_EXEC)` → `dlopen(path, RTLD_NOW)` → `int3` → `munmap` → `detach`.
- Payload не меняет код цели: `watcher.so` просто пишет строку в лог из `constructor`.
- Канал связи payload'а с внешним миром — переменная окружения цели (`GOPTRACE_WATCH_LOG`):
  у внедряемой библиотеки нет ни своего `argv`, ни другого способа получить конфигурацию.

## Состав

| Файл | Роль |
|------|------|
| `watcher.c` | payload: `constructor`/`destructor` пишут событие в лог |
| `run.sh`    | сборка, запуск цели, инъекция, проверка лога |

## Запуск

```bash
bash run.sh
```

Скрипт соберёт `bin/go-ptrace` и `watcher.so`, поднимет `sleep 3600` как цель, внедрит в неё
библиотеку и выведет содержимое лога цели. В конце — строка `PASS: ...`.

При `kernel.yama.ptrace_scope=1` скрипт сам перезапустится внутри unprivileged user
namespace (`unshare -Ur`), где есть `CAP_SYS_PTRACE` для своих процессов — без `sudo` и без
изменения sysctl. Подробности — в `../_lib.sh`.

## Ожидаемый вывод

```
[go-ptrace] building .../bin/go-ptrace
[go-ptrace] building payload .../watcher.so
[go-ptrace] starting target (sleep 3600)
[go-ptrace] injecting into pid 12345
Injecting .../watcher.so into process 12345...
attached to pid 12345
resolved dlopen at 0x7f...
dlopen returned handle 0x...
released the ... region at 0x...
Injection successful!
[go-ptrace] target log:
    [watcher] pid=12345 tid=12345 loaded

PASS: watcher.so loaded into pid 12345; constructor logged 'loaded'
```

## На что смотреть

- `dlopen returned handle 0x...` — ненулевой handle значит библиотека загрузилась (handle `0x0`
  был бы ошибкой `dlopen`).
- Строки `released the ... region` — scratch-память под путь и шеллкод освобождена удалённым
  `munmap`; в цели не остаётся исполняемой анонимной памяти.
- После `PASS` цель жива и detached: `TracerPid` у неё снова `0`.
