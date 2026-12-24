import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { api } from "../api";
import { Icon } from "../components/Icon";
import { t } from "../i18n";
import { phone } from "../phone";
import type { Vex } from "../store";

const time = (ms: number) => new Date(ms).toLocaleTimeString("en-GB");

/** The Rust side redacts every line before it gets here. */
export function Logs({ vex }: { vex: Vex }) {
  const { logs } = vex;
  const box = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const [done, setDone] = useState<"copied" | "copyFailed" | "saved" | null>(null);

  useLayoutEffect(() => {
    if (follow.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [logs]);

  useEffect(() => {
    if (!done) return;
    const timer = setTimeout(() => setDone(null), 3000);
    return () => clearTimeout(timer);
  }, [done]);

  function copy() {
    const text = logs.map((l) => `${time(l.time)} ${l.text}`).join("\r\n");
    navigator.clipboard.writeText(text).then(
      () => setDone("copied"),
      () => setDone("copyFailed"),
    );
  }

  return (
    <div className="stack fill">
      <header className="page-head">
        <h1>{t("logs.title")}</h1>
        <span className="note" role="status">{done ? t(`logs.${done}`) : t("logs.note")}</span>
        <button className="button" disabled={!logs.length} onClick={copy}>
          <Icon name="copy" /> {t("logs.copy")}
        </button>
        {!phone() && (
          <button className="button" disabled={!logs.length} onClick={() => api.saveLogs().then((ok) => ok && setDone("saved"), vex.fail)}>
            <Icon name="save" /> {t("logs.save")}
          </button>
        )}
        <button className="button" disabled={!logs.length} onClick={vex.clearLogs}>
          <Icon name="eraser" /> {t("logs.clear")}
        </button>
      </header>
      <div
        ref={box}
        className="card log"
        tabIndex={0}
        aria-label={t("logs.title")}
        onScroll={(e) => {
          const el = e.currentTarget;
          follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
      >
        {logs.length === 0 ? (
          <p className="empty">{t("logs.empty")}</p>
        ) : (
          logs.map((l) => (
            <p key={l.seq} dir="ltr">
              <time>{time(l.time)}</time> {l.text}
            </p>
          ))
        )}
      </div>
    </div>
  );
}
