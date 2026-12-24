// What the screens show, kept up to date from the Rust side's events.
import { useCallback, useEffect, useRef, useState } from "react";
import { api, asError, on, type AppData, type AppError, type LogLine, type State, type Traffic, type VpnSetup } from "./api";

export const SAMPLES = 30;
const MAX_LOGS = 1000;

export type Flow = { down: number[]; up: number[]; total: number };
const NO_FLOW: Flow = { down: Array(SAMPLES).fill(0), up: Array(SAMPLES).fill(0), total: 0 };

function addTraffic(flow: Flow, t: Traffic): Flow {
  return {
    down: [...flow.down.slice(1), t.down],
    up: [...flow.up.slice(1), t.up],
    total: t.totalUp + t.totalDown,
  };
}

/** Lines in order, each `seq` once. */
function addLogs(lines: LogLine[], more: LogLine[]): LogLine[] {
  const last = lines.length ? lines[lines.length - 1].seq : 0;
  if (more.every((l) => l.seq > last)) return [...lines, ...more].slice(-MAX_LOGS);
  const all = new Map([...lines, ...more].map((l) => [l.seq, l]));
  return [...all.values()].sort((a, b) => a.seq - b.seq).slice(-MAX_LOGS);
}

export function useVex() {
  const [state, setState] = useState<State | null>(null);
  const [data, setData] = useState<AppData | null>(null);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [flow, setFlow] = useState<Flow>(NO_FLOW);
  const [failure, setFailure] = useState<AppError | null>(null);
  const request = useRef(0);
  const [vpn, setVpn] = useState<VpnSetup | null>(null);
  /** The setup dialog, if open. Once set up, `use` switches to Whole PC, `connect` is the server that was asked for, and `share` says that sharing needed it. */
  const [setup, setSetup] = useState<{ use: boolean; connect?: string; share?: boolean } | null>(null);

  const fail = useCallback((e: unknown) => setFailure(asError(e)), []);

  /** Only the newest answer counts. */
  const reload = useCallback(() => {
    const mine = ++request.current;
    api.listData().then((d) => mine === request.current && setData(d), fail);
  }, [fail]);

  useEffect(() => {
    let live = true;
    let heard = false;
    const listening = Promise.all([
      on("state", (s) => {
        heard = true;
        setState(s);
        if (s.status !== "connected") setFlow(NO_FLOW);
      }),
      on("refused", setFailure),
      on("log", (line) => setLogs((l) => addLogs(l, [line]))),
      on("traffic", (t) => setFlow((f) => addTraffic(f, t))),
      on("probe", (probe) =>
        setData(
          (d) =>
            d && {
              ...d,
              profiles: d.profiles.map((p) =>
                p.id !== probe.id
                  ? p
                  : probe.kind === "latency"
                    ? { ...p, latencyMs: probe.latencyMs, testError: probe.error }
                    : { ...p, speedMbps: probe.speedMbps, testError: probe.error },
              ),
            },
        ),
      ),
      on("data", reload),
      on("vpnSetup", ({ state, open }) => {
        setVpn(state);
        if (open) setSetup({ use: true });
      }),
    ]);
    // Listen first, so that nothing falls between the answer and the events.
    listening.then(() => {
      if (!live) return;
      api.getState().then((s) => live && !heard && setState(s), fail);
      api.getLogs().then((l) => live && setLogs((now) => addLogs(now, l)), fail);
      reload();
    }, fail);
    return () => {
      live = false;
      listening.then((stop) => stop.forEach((off) => off()), () => {});
    };
  }, [fail, reload]);

  const clearLogs = useCallback(() => {
    api.clearLogs().then(() => setLogs([]), fail);
  }, [fail]);

  return { state, data, logs, flow, failure, setFailure, fail, clearLogs, vpn, setVpn, setup, setSetup };
}

export type Vex = ReturnType<typeof useVex>;
