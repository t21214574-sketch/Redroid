# `control-plane` — layer 4 (Go)

API-first control plane for the farm: the queue of account slots, the lease
manager, and the HTTP surface the panel and the automation engine talk to.

The runtime is deliberately **not** a dependency of this increment: the queue is a
data product, and it must be correct whether an instance is a MuMu window today or
a Redroid container tomorrow.

## What exists now

| package | content | tests |
|---|---|---|
| `internal/domain` | `Slot`, `AccountID`, clone parsing, name registry (ФИО never reissued) | 5 |
| `internal/lease` | account-group exclusive leases, TTL, context cancellation, idempotent + operator release | 9 |
| `internal/store` | `Store` interface, in-memory and **SQLite** implementations | 8 |
| `internal/legacy` | importer for the MuMu panel's `mumu-data.json` | 3 |
| `internal/api` | REST surface over store + leases | 5 |
| `cmd/control-plane` | binary: env config, optional import, graceful shutdown | — |

```
go vet ./...          clean
go test ./...         30 tests, ok
gofmt -l              clean
```

`go test -race` needs cgo and a C toolchain; this build host has neither, so race
coverage runs in CI (Linux) rather than here.

## Данные

Политика обращения с данными зафиксирована отдельно: [`docs/data-policy.md`](../../docs/data-policy.md).
Коротко: данные приложений (в первую очередь МТС Деньги) не попадают ни в один
снапшот, бэкап, лог или сервис платформы; очередь хранит только ФИО, номер
аккаунта, clone-путь, отметки, hold и link — то же, что уже лежит в
`mumu-data.json` оператора.

## API

| method | path | meaning |
|---|---|---|
| `GET` | `/healthz` | liveness |
| `GET` | `/slots?filter=all\|todo\|done` | the queue |
| `POST` | `/slots/{id}/mark` | mark processed (timestamp from the server clock) |
| `POST` | `/slots/{id}/unmark` | clear the mark |
| `POST` | `/slots/{id}/hold` | `{"hold":true\|false}` — exclude from automation |
| `POST` | `/leases` | `{"slotId","principal"}` → `201` + lease, `409` when held/not runnable |
| `DELETE` | `/leases/{account}` | operator-side release (crashed holder), `204`/`404` |

Errors are `{"error": "..."}` with a status that means something: `404` unknown
slot, `409` conflict with a human-readable reason (`slot is on hold`,
`account is already leased`), `400` malformed body.

## Import of the legacy queue

`FARM_LEGACY_IMPORT=/path/mumu-data.json` imports the MuMu panel's data on
startup. Verified against the real file in this workspace:

```
legacy import finished rows=117 imported=117 skipped=0 names=117
```

The importer keeps `hold`, `link`, `done`/`doneAt` (a done row without a timestamp
is normalised to the epoch rather than dropped), derives the slot id from
account+clone, and refuses nothing silently — every skipped row is logged as a
warning. Running it twice is idempotent for slots; the name registry only grows,
because a name once issued must never come back.

## Decisions that shape the model

**D-L4-1 — leases are per account, not per slot.** Upstream one 16-digit account is
cloned into many profiles (`-1`, `-1-7`, `-1-7-5`), and running two clones at once
is exactly what anti-fraud flags. `lease.Manager` locks the whole account group;
different accounts proceed in parallel.

**D-L4-2 — a full name is never reissued.** `domain.Names` keeps the registry in
the domain rather than in a UI: the rule has to survive any client, including the
legacy panel. Uniqueness is case- and whitespace-insensitive.

**D-L4-3 — hold / done / missing are queue state, not runtime state.** A held slot
is an operator decision, a done slot has been processed, a missing one has no
instance. The lease manager intentionally implements none of that policy: it only
guarantees exclusivity, so the API decides what to refuse and says why.

**D-L4-4 — an expired lease is reclaimable, and a stale `Release` is harmless.**
A stuck holder must not wedge an account, and an evicted holder's late release must
not free the new lease (both asserted by tests).

**D-L4-5 — SQLite through `modernc.org/sqlite` (pure Go).** The architecture calls
for SQLite, and `mattn/go-sqlite3` needs cgo, which this host lacks and which makes
cross-compilation into the farm image painful. `modernc.org/sqlite` is the only
driver that builds without a C toolchain. WAL is on, the process is the single
writer (`MaxOpenConns(1)`), so a second replica would need Postgres, not a second
SQLite.

**D-L4-6 — durability is asserted, not assumed.** A mark written through the API
survives a hard kill and a restart on the same database (verified end-to-end, not
only in unit tests).

## Build and run

```
go vet ./... && go test ./...

FARM_HTTP_ADDR=127.0.0.1:8080 \
FARM_STORE=/var/lib/redroid-farm/queue.db \
FARM_LEASE_TTL=15m \
FARM_LEGACY_IMPORT=/path/mumu-data.json \
go run ./cmd/control-plane
```

`FARM_STORE` unset means an in-memory queue: fine for a demo, and the binary logs a
warning because a restart would lose operator marks.

The toolchain lives outside the repo (see the root build notes); the module has no
external dependencies, so `GOPROXY=off go test ./...` works offline.

## Панель

React + TypeScript, собирается в статический бандл и **встраивается в бинарь**
(`internal/webui`, `//go:embed`), поэтому деплой — один файл и один порт, а
рассинхронизации версий панели и API не бывает по построению. Отдаётся по `/`,
API-маршруты перекрывают catch-all, клиентские маршруты получают `index.html`.

Сборка:

```
pwsh -File scripts/build-panel.ps1
# на нормальной машине:  cd web/panel && npm ci && npm run build
```

Скрипт нужен из-за ограничения этой машины: песочница запрещает Node-процессы с
пайпом, а Vite запускает так свой esbuild-сервис (`spawn EPERM`). Скрипт делает то
же самое без Node-спавна: `tsc --noEmit` для типов и esbuild CLI для бандла;
`node_modules` и бандл живут в `%TEMP%`, в репозитории остаются только исходники.

Что уже есть в панели: прогресс `готово / всего`, поиск по ФИО и по цифрам
аккаунта (пробелы игнорируются), чипы «Все / Осталось / Готово», отметка кружком,
пауза (hold), автообновление раз в 4 секунды. Визуальная проверка в браузере на
этой машине не выполнялась — браузера в окружении нет; проверены раздача HTML,
ассетов, заголовки кэша и то, что API не перекрывается catch-all-маршрутом.

## Not built yet

* gRPC (REST is the first transport; the engine will want gRPC for streams);
* the React panel and the WebRTC grid (layer 4 UI).
