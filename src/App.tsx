import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, asError, type AppError, type ImportSummary, type Profile } from "./api";
import { AddDialog, type Add } from "./components/AddDialog";
import { Banner } from "./components/Banner";
import { Dialog } from "./components/Dialog";
import { Icon } from "./components/Icon";
import { Result } from "./components/Result";
import { SetupVpn } from "./components/SetupVpn";
import { TitleBar } from "./components/TitleBar";
import { desktop } from "./desktop";
import { setLanguage, t } from "./i18n";
import { phone } from "./phone";
import { Home, MANUAL } from "./screens/Home";
import { Logs } from "./screens/Logs";
import { Usage } from "./screens/Usage";
import { Servers } from "./screens/Servers";
import { Settings } from "./screens/Settings";
import { useVex } from "./store";

const SCREENS = ["home", "servers", "usage", "logs", "settings"] as const;
type Screen = (typeof SCREENS)[number];
type Theme = "light" | "dark";

function firstTheme(): Theme {
  const stored = localStorage.getItem("theme");
  if (stored === "light" || stored === "dark") return stored;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function Loading() {
  return (
    <div className="stack" role="status" aria-label={t("common.loading")}>
      <div className="skeleton block hero-size" />
      <div className="skeleton block tabs-size" />
      <div className="skeleton block usage-size" />
      <div className="skeleton block" />
    </div>
  );
}

export default function App() {
  const vex = useVex();
  const { state, data, failure, setFailure, fail, setVpn, setSetup } = vex;
  // The last language used, until the settings arrive. Set before anything below reads a text.
  const language = data?.settings.language ?? (localStorage.getItem("language") === "fa" ? "fa" : "en");
  setLanguage(language);
  const [screen, setScreen] = useState<Screen>("home");
  const [theme, setTheme] = useState<Theme>(firstTheme);
  const [asking, setAsking] = useState<Profile | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [dismissed, setDismissed] = useState<ReadonlySet<AppError>>(new Set());

  const [tab, setTab] = useState(() => localStorage.getItem("homeTab"));
  const [addOpen, setAddOpen] = useState(false);
  const [pending, setPending] = useState(0);
  const [results, setResults] = useState<ImportSummary[]>([]);
  const queue = useRef(Promise.resolve());
  const waiting = useRef(0);
  const adding = pending > 0;

  const pickTab = useCallback((id: string) => {
    localStorage.setItem("homeTab", id);
    setTab(id);
  }, []);

  const add = useCallback<Add>(
    (work, loose) => {
      setAddOpen(false);
      // An add made while another runs waits its turn, and both report.
      if (waiting.current === 0) {
        setResults([]);
        setFailure(null);
      }
      setPending(++waiting.current);
      queue.current = queue.current.then(async () => {
        try {
          const summary = await work();
          if (summary) {
            setResults((all) => [...all, summary]);
            if (summary.group) pickTab(summary.group);
            else if (loose && summary.added > 0) pickTab(MANUAL);
          }
        } catch (e) {
          fail(e);
        } finally {
          setPending(--waiting.current);
        }
      });
    },
    [setFailure, fail, pickTab],
  );

  useEffect(desktop, []);

  /** A newer release, until its notice is closed. */
  const [release, setRelease] = useState<string | null>(null);
  // Nothing is said when the check at start finds nothing or fails.
  useEffect(() => {
    api.checkUpdate().then(
      (version) => version && setRelease(version),
      () => {},
    );
  }, []);

  // Ctrl+V outside a text field adds what was copied, unless a dialog is asking
  // for something else.
  useEffect(() => {
    const inField = (e: Event) => e.target instanceof Element && !!e.target.closest("input, textarea, [contenteditable]");
    const paste = (e: ClipboardEvent) => {
      if (inField(e) || document.querySelector("dialog[open]:not([data-paste])")) return;
      const text = e.clipboardData?.getData("text") ?? "";
      if (!text.trim()) return;
      e.preventDefault();
      add(() => api.addText(text), true);
    };
    // Held keys would paste over and over.
    const held = (e: KeyboardEvent) => {
      if (e.repeat && e.code === "KeyV" && (e.ctrlKey || e.metaKey) && !inField(e)) e.preventDefault();
    };
    document.addEventListener("paste", paste);
    document.addEventListener("keydown", held);
    return () => {
      document.removeEventListener("paste", paste);
      document.removeEventListener("keydown", held);
    };
  }, [add]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useLayoutEffect(() => {
    localStorage.setItem("language", language);
    document.documentElement.lang = language;
    document.documentElement.dir = language === "fa" ? "rtl" : "ltr";
  }, [language]);

  useEffect(() => {
    if (state?.status !== "connecting") setCancelling(false);
  }, [state]);

  const start = useCallback(
    (id: string) => {
      setFailure(null);
      // Any other failure also comes as a state or a `refused` event.
      // These two fail before the connection starts, so only the answer says so.
      api.connect(id).catch((e) => {
        const error = asError(e);
        if (error.code === "internal" || error.code === "notFound") setFailure(error);
        if (error.code === "vpnSetup" || error.code === "vpnUpdate") {
          setVpn(error.code === "vpnSetup" ? "missing" : "needsUpdate");
          setSetup({ use: false, connect: id });
        }
      });
    },
    [setFailure, setVpn, setSetup],
  );

  const connect = useCallback(
    (id: string) => {
      const profile = data?.profiles.find((p) => p.id === id);
      // Asked before anything starts, so the current connection stays up.
      if (profile?.warning) setAsking(profile);
      else start(id);
    },
    [data, start],
  );

  /** A click on a server. It switches a running connection, and otherwise only chooses: the connect button connects. */
  const pick = useCallback(
    (id: string) => {
      if (state?.status !== "connected" && state?.status !== "connecting") api.selectServer(id).catch(fail);
      else if (state.id !== id) connect(id);
    },
    [state, connect, fail],
  );

  const disconnect = useCallback(() => {
    if (state?.status === "connecting") setCancelling(true);
    api.disconnect().catch(fail);
  }, [state, fail]);

  const error = state?.status === "disconnected" || state?.status === "blocked" ? state.error : null;
  const proxyError = state?.status === "disconnected" || state?.status === "connected" ? state.proxyError : null;

  // A connect from the tray or at start cannot ask; the screen does it now.
  useEffect(() => {
    for (const e of [failure, error]) {
      if (e?.code !== "insecureNotConfirmed" || !data || dismissed.has(e)) continue;
      const profile = data.profiles.find((p) => p.id === e.detail);
      if (profile?.warning) {
        setAsking(profile);
        setDismissed((d) => new Set(d).add(e));
      }
    }
  }, [failure, error, data, dismissed]);

  function confirm(profile: Profile) {
    setAsking(null);
    api.confirmInsecure(profile.id).then(() => start(profile.id), fail);
  }

  /** Again to the server in use, with what is saved now. */
  function reconnect() {
    const id = state?.status === "connected" || state?.status === "connecting" ? state.id : data?.settings.lastProfile;
    if (id) connect(id);
  }

  function setUpDone() {
    const next = vex.setup;
    setSetup(null);
    if (next?.connect) connect(next.connect);
    else if (next?.use) api.setMode("WholePc").catch(fail);
  }

  function toggleTheme() {
    const next = theme === "dark" ? "light" : "dark";
    localStorage.setItem("theme", next);
    setTheme(next);
  }

  // A failed change of mode is told both ways.
  const shown = failure?.code === error?.code && failure?.detail === error?.detail;
  const dismiss = (e: AppError) => setDismissed((d) => new Set(d).add(e));
  const themeLabel = t(theme === "dark" ? "nav.light" : "nav.dark");

  return (
    <div className={phone() ? "app phone" : "app"}>
      {!phone() && <TitleBar />}
      <div className="win">
        <aside>
          <nav aria-label={t("nav.label")}>
            {SCREENS.map((s) => (
              <button key={s} aria-current={screen === s ? "page" : undefined} aria-label={t(`nav.${s}`)} title={t(`nav.${s}`)} onClick={() => setScreen(s)}>
                <Icon name={s} />
                <span>{t(`nav.${s}`)}</span>
              </button>
            ))}
          </nav>
          <button className="theme" aria-label={themeLabel} title={themeLabel} onClick={toggleTheme}>
            <Icon name={theme === "dark" ? "sun" : "moon"} />
            <span>{themeLabel}</span>
          </button>
        </aside>
        <main>
          <div className={`content screen-${screen}`} key={screen}>
            {proxyError?.code === "proxyChanged" && state?.status === "connected" ? (
              <Banner
                error={proxyError}
                action={
                  <button className="button" onClick={() => start(state.id)}>
                    {t("home.useAgain")}
                  </button>
                }
              />
            ) : proxyError?.code === "proxyBackup" ? (
              !dismissed.has(proxyError) && <Banner error={proxyError} onDismiss={() => dismiss(proxyError)} />
            ) : (
              proxyError && <Banner error={proxyError} text={t("error.proxyRestore")} />
            )}
            {error && !dismissed.has(error) && <Banner error={error} onDismiss={() => dismiss(error)} />}
            {data?.notices.map((n, i) => !dismissed.has(n) && <Banner key={i} error={n} onDismiss={() => dismiss(n)} />)}
            {failure && !dismissed.has(failure) && !shown && <Banner error={failure} onDismiss={() => setFailure(null)} />}
            {release && (
              <section className="notice" role="status">
                <p>{t("update.available", { version: release })}</p>
                <button className="button primary" onClick={() => api.openReleasePage().catch(fail)}>
                  {t("update.open")}
                </button>
                <button className="button" onClick={() => setRelease(null)}>
                  {t("common.dismiss")}
                </button>
              </section>
            )}
            {adding && (
              <section className="card result" role="status">
                <p>
                  <span className="skeleton" /> {t("add.working")}
                </p>
              </section>
            )}
            {/* Home shows a failed subscription on its own tab. */}
            {results.map(
              (result, i) =>
                !(screen === "home" && result.group && result.error) && (
                  <Result key={i} summary={result} onClose={() => setResults((all) => all.filter((x) => x !== result))} />
                ),
            )}
            {!data || !state ? (
              <Loading />
            ) : screen === "home" ? (
              <Home
                vex={vex}
                onConnect={connect}
                onPick={pick}
                onDisconnect={disconnect}
                onReconnect={reconnect}
                cancelling={cancelling}
                tab={tab}
                onTab={pickTab}
                onAdd={() => setAddOpen(true)}
                adding={adding}
              />
            ) : screen === "servers" ? (
              <Servers vex={vex} onConnect={connect} onPick={pick} onDisconnect={disconnect} onAdd={() => setAddOpen(true)} adding={adding} />
            ) : screen === "usage" ? <Usage vex={vex} /> : screen === "logs" ? (
              <Logs vex={vex} />
            ) : (
              <Settings vex={vex} onReconnect={reconnect} onRelease={setRelease} />
            )}
          </div>
        </main>
      </div>
      {vex.setup && <SetupVpn state={vex.vpn} share={vex.setup.share} onDone={setUpDone} onClose={() => setSetup(null)} />}
      {addOpen && <AddDialog onClose={() => setAddOpen(false)} onAdd={add} />}
      {asking && (
        <Dialog title={t("insecure.title", { name: asking.name })} onClose={() => setAsking(null)}>
          <p>{t(`insecure.${asking.warning}`)}</p>
          <p className="hint">{t("insecure.remember")}</p>
          <div className="actions">
            <button className="button" data-first onClick={() => setAsking(null)}>
              {t("common.cancel")}
            </button>
            <button className="button danger" onClick={() => confirm(asking)}>
              {t("insecure.confirm")}
            </button>
          </div>
        </Dialog>
      )}
    </div>
  );
}
