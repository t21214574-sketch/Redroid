import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { fetchSlots, markSlot, setHold, type Filter, type Slot } from "./api";

const REFRESH_MS = 4000;

function normalise(text: string): string {
  return text.toLowerCase().replace(/ё/g, "е").trim();
}

// The panel's search follows the operator's habit: by name (case- and ё-insensitive)
// or by the account digits, ignoring the spaces the account is displayed with.
function matches(slot: Slot, query: string): boolean {
  const needle = normalise(query);
  if (!needle) {
    return true;
  }
  if (normalise(slot.fullName).includes(needle)) {
    return true;
  }
  const digits = needle.replace(/\D/g, "");
  return digits.length > 0 && slot.account.replace(/\D/g, "").includes(digits);
}

function formatAccount(account: string): string {
  return account.replace(/(\d{4})(?=\d)/g, "$1 ");
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  const day = String(date.getDate()).padStart(2, "0");
  const month = String(date.getMonth() + 1).padStart(2, "0");
  return `${day}.${month}.${String(date.getFullYear()).slice(2)}`;
}

export function App() {
  const [slots, setSlots] = useState<Slot[]>([]);
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [lastSync, setLastSync] = useState<Date | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const next = await fetchSlots();
      setSlots(next);
      setError(null);
      setLastSync(new Date());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "не удалось прочитать очередь");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => {
      void load();
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") {
        event.preventDefault();
        searchRef.current?.focus();
      }
      if (event.key === "Escape" && document.activeElement === searchRef.current) {
        setQuery("");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const toggle = useCallback(
    async (slot: Slot) => {
      setBusy(slot.id);
      try {
        const updated = await markSlot(slot.id, !slot.done);
        setSlots((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "не удалось изменить отметку");
      } finally {
        setBusy(null);
      }
    },
    [],
  );

  const toggleHold = useCallback(async (slot: Slot) => {
    setBusy(slot.id);
    try {
      const updated = await setHold(slot.id, !slot.hold);
      setSlots((current) => current.map((item) => (item.id === updated.id ? updated : item)));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "не удалось изменить паузу");
    } finally {
      setBusy(null);
    }
  }, []);

  const done = slots.filter((slot) => slot.done).length;
  const visible = useMemo(
    () =>
      slots.filter((slot) => {
        if (filter === "todo" && slot.done) {
          return false;
        }
        if (filter === "done" && !slot.done) {
          return false;
        }
        return matches(slot, query);
      }),
    [slots, filter, query],
  );

  return (
    <div className="panel">
      <header className="header">
        <div className="progress" aria-label="прогресс">
          <span className="progress-done">{done}</span>
          <span className="progress-total">/ {slots.length}</span>
        </div>
        <div className="header-side">
          <button className="refresh" type="button" onClick={() => void load()} title="Обновить (опрос каждые 4 с)">
            ⟳
          </button>
          <span className="sync">{lastSync ? lastSync.toLocaleTimeString("ru-RU") : "—"}</span>
        </div>
      </header>

      <input
        ref={searchRef}
        className="search"
        value={query}
        onChange={(event) => setQuery(event.target.value)}
        placeholder="Поиск: ФИО или цифры"
        aria-label="Поиск"
      />

      <div className="chips" role="tablist">
        {(
          [
            ["all", "Все"],
            ["todo", "Осталось"],
            ["done", "Готово"],
          ] as const
        ).map(([value, label]) => (
          <button
            key={value}
            role="tab"
            aria-selected={filter === value}
            className={`chip ${filter === value ? "chip-active" : ""}`}
            type="button"
            onClick={() => setFilter(value)}
          >
            {label}
          </button>
        ))}
      </div>

      {error ? <div className="error">{error}</div> : null}

      <ul className="list">
        {loading ? <li className="empty">Загрузка…</li> : null}
        {!loading && visible.length === 0 ? (
          <li className="empty">
            Ничего не найдено{query ? " — Esc очистит поиск" : ""}
          </li>
        ) : null}
        {visible.map((slot) => (
          <li key={slot.id} className={`row ${slot.hold ? "row-hold" : ""}`}>
            <button
              type="button"
              className={`circle ${slot.done ? "circle-done" : ""}`}
              aria-label={slot.done ? "снять отметку" : "отметить"}
              disabled={busy === slot.id}
              onClick={() => void toggle(slot)}
            >
              {slot.done ? "✓" : ""}
            </button>

            <div className="row-body">
              <span className={`name ${slot.done ? "name-done" : ""}`}>
                {slot.fullName || "— без ФИО"}
              </span>
              <span className="meta">
                {formatAccount(slot.account)}
                {slot.clone ? ` · ${slot.clone}` : ""}
                {slot.missing ? " · нет инстанса" : ""}
              </span>
            </div>

            <div className="row-side">
              <span className="date">
                {slot.hold ? "пауза" : slot.done ? "готово" : formatDate(slot.createdAt)}
              </span>
              <button
                type="button"
                className="hold"
                aria-label={slot.hold ? "снять с паузы" : "поставить на паузу"}
                disabled={busy === slot.id}
                onClick={() => void toggleHold(slot)}
              >
                {slot.hold ? "▶" : "⏸"}
              </button>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
