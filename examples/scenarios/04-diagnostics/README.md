# Сценарий 04 — диагностика и отказы

Показывает слой валидации, который работает **до** всякого ptrace: разбор аргументов,
read-only precheck и `--dry-run`. Сценарий не требует ни root, ни user namespace, ни живого
объекта инъекции — его можно запускать первым на самом закрытом хосте, чтобы понять, дойдёт ли
вообще дело до attach.

## Что демонстрируется

- `--dry-run` — план инъекции только по `/proc` (адрес `dlopen`, размер шеллкода, payload) без
  единого ptrace-вызова. Безопасен даже против процессов, которые вам не разрешено трейсить.
- Отказы с объясняющим сообщением: относительный путь, отсутствующие флаги, неизвестный флаг,
  несуществующий PID (в dry-run и в реальной попытке), путь длиннее страницы.
- Разделение слоёв: часть ошибок ловится парсером аргументов, часть — precheck'ом перед seize.

## Состав

| Файл | Роль |
|------|------|
| `run.sh` | набор проверок «ожидаемый отказ» на реальном CLI |

## Запуск

```bash
bash run.sh
```

Привилегий не нужно (`ptrace_scope` и root не спрашиваются). Скрипт собирает CLI и прогоняет
семь отказных путей плюс один успешный `--dry-run` по собственному PID.

## Ожидаемый вывод

```
[go-ptrace] 1) --dry-run against a live pid (read-only, no ptrace)
[go-ptrace] ok: dry-run plans the injection
[go-ptrace] 2) relative --so is rejected (it is resolved in the target's namespace)
[go-ptrace] ok: relative path rejected
...
[go-ptrace] 7) library path longer than one page is rejected
[go-ptrace] ok: over-long path

PASS: dry-run planned an injection and all 7 refusal paths reported the expected diagnosis
```

## Справочник сообщений

| Ситуация | Сообщение | Причина |
|----------|-----------|---------|
| Относительный `--so` | `library path must be absolute ...` | цель резолвит путь в своём mount-namespace и cwd |
| Нет `--pid` / `--so` | `--pid is required` / `--so is required` | обязательные флаги |
| Неизвестный флаг | `unknown flag: --...` | защита от опечаток |
| Мёртвый PID (dry-run) | `cannot resolve dlopen in pid N ... no such file` | нет `/proc/<pid>/maps` |
| Мёртвый PID (реально) | `process N does not exist` | precheck до seize |
| Путь ≥ 4096 байт | `library path too long: N bytes` | payload должен влезть в одну страницу |

Дальше по иерархии отказов (нужен уже attach): `is a zombie`, `already traced by pid N`,
`operation not permitted: kernel.yama.ptrace_scope is N`. Сценарии 01–03 показывают успешный
путь с подъёмом привилегий через `unshare -Ur`.
