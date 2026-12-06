# redroid-farm

Платформа для запуска, изоляции и автоматизации пула Android-контейнеров (Redroid):
уникальный отпечаток устройства на инстанс, стабильная сетевая идентичность,
некоординатное управление UI и устойчивость к детекту эмулятора.

Репозиторий — монорепо из трёх стеков. Каждый модуль живёт отдельным пакетом со
своим публичным API; слои не смешиваются.

| каталог | слой | стек | состояние |
|---|---|---|---|
| [`crates/adb-multiplexer`](crates/adb-multiplexer/README.md) | L2 — ADB-мультиплексор | Rust | готов, 117 тестов на Linux / 113 на Windows |
| [`crates/device-agent-proto`](crates/device-agent-proto) | L2 — протокол агента | Rust | готов, 7 тестов |
| [`crates/device-agent`](crates/device-agent) | L2 — агент в контейнере | Rust | контракт (реализация — следующий инкремент) |
| [`crates/device-agent-connector`](crates/device-agent-connector) | L2 — клиент агента | Rust | контракт (реализация — следующий инкремент) |
| [`go/control-plane`](go/control-plane/README.md) | L4 — очередь, лизы, REST, панель | Go + React | готов, 30 тестов |
| [`web/panel`](web/panel) | L4 — UI очереди | React + TS | собирается, встраивается в бинарь |

Документы: [политика работы с данными](docs/data-policy.md),
[матрица хостов (Windows/WSL2/Linux)](docs/hosts.md).

## Проверки

То же, что гоняет CI, можно запустить локально.

```bash
# Rust (Linux/macOS; на Windows unix-ветки не компилируются по cfg)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings -A clippy::todo
cargo test --workspace --all-targets

# Go
cd go/control-plane
gofmt -l . && go vet ./... && go test -race ./...

# Панель
cd web/panel
npm ci && npm run build
```

На Windows-хосте Rust собирается через локальное зеркало crates.io (см.
[`crates/adb-multiplexer/README.md`](crates/adb-multiplexer/README.md)), а unix-ветки
проверяются в WSL2:

```powershell
wsl --exec bash -lc "bash /mnt/c/.../redroid-farm/scripts/wsl-gate.sh"
```

## CI

[`.github/workflows`](.github/workflows) — три независимых пайплайна:

| workflow | что проверяет |
|---|---|
| `rust.yml` | Linux: fmt, clippy (`-D warnings`), все тесты, включая unix-сокеты; Windows: сборка `cfg(not(unix))` и тесты |
| `go.yml` | `gofmt`, `go vet`, `go test -race` (race-детектор требует cgo → только Linux) |
| `panel.yml` | `npm ci`, типы и бандл Vite, артефакт `panel-dist` |

Тулчейн закреплён в [`rust-toolchain.toml`](rust-toolchain.toml): зелёный CI означает
ту же версию компилятора, что у разработчиков.

## Запуск control plane

```bash
cd go/control-plane
FARM_STORE=$PWD/queue.db \
FARM_LEGACY_IMPORT=/path/to/mumu-data.json \
go run ./cmd/control-plane
# панель и API на http://127.0.0.1:8080
```

## Границы

Данные приложений (в первую очередь МТС Деньги) не попадают ни в снапшоты, ни в
бэкапы, ни в логи — см. [`docs/data-policy.md`](docs/data-policy.md).
