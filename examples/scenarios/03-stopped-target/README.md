# Сценарий 03 — инъекция в остановленную цель (SIGSTOP)

Иногда цель уже стоит в job-control stop — её приостановили externally через `SIGSTOP`
(например, оператор или shell через `Ctrl-Z`). Трейсер обязан уметь с таким_case: поднять стоп
через `SIGCONT`, выполнить инъекцию и **вернуть процесс в остановленное состояние**, в котором
он его застал. Это сценарий T41.

## Что демонстрируется

- `PTRACE_SEIZE` к процессу в group-stop и подъём стопа ровно одним `SIGCONT` (без SIGCONT-шторма).
- Наш собственный `SIGCONT` — отдельный signal-delivery-stop, который глушится, а не реинжектится.
- После `detach` цель снова в состоянии `T` — оператор не потерял свой `Ctrl-Z`.
- `constructor` payload'а отработал, хотя в момент attach цель была заморожена.

## Состав

| Файл | Роль |
|------|------|
| `idle.c`   | цель: один тред, просто `sleep` (чисто останавливается по SIGSTOP) |
| `marker.c` | payload: `constructor` пишет в лог, что загрузился |
| `run.sh`   | старт цели, `SIGSTOP`, инъекция, проверка стопа до/после и лога |

## Запуск

```bash
bash run.sh
```

Скрипт поднимает цель, отправляет ей `SIGSTOP`, ждёт перехода в состояние `T`, внедряет
библиотеку и проверяет, что constructor отработал, а после detach цель **снова остановлена** и
не трейсится. При `ptrace_scope=1` перезапустится внутри `unshare -Ur` (см. `../_lib.sh`).

## Ожидаемый вывод

```
[go-ptrace] stopping the target with SIGSTOP
[go-ptrace] target state before injection: T (stopped)
[go-ptrace] injecting into stopped pid 12345
...
dlopen returned handle 0x...
Injection successful!
[go-ptrace] target log:
    [marker] loaded pid=12345 tid=12345
[go-ptrace] target state after injection: T (stopped, as before)

PASS: marker.so injected into a SIGSTOP'ed target; constructor ran; stop restored on detach
```

## На что смотреть

- `state before injection: T` и `state after injection: T` — состояние восстановлено: мы не
  «разморозили» чужую паузу.
- `TracerPid=0` после detach — цель больше не под нашим контролем.
- Строка `[marker] loaded` в логе — шеллкод всё-таки выполнился внутри замороженной цели
  (стоп был поднят на время инъекции).
