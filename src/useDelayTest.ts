import { useEffect, useState } from "react";
import { api, on } from "./api";
import type { Vex } from "./store";

/** The servers still waiting for their delay. */
export function useDelayTest(vex: Vex) {
  const [testing, setTesting] = useState<ReadonlySet<string>>(new Set());

  // Each row stops waiting as soon as its own result is in.
  useEffect(() => {
    const listening = on("probe", (probe) => {
      if (probe.kind === "latency") setTesting((ids) => new Set([...ids].filter((id) => id !== probe.id)));
    });
    return () => void listening.then((off) => off());
  }, []);

  function testDelay(ids: string[]) {
    setTesting(new Set(ids));
    api.testLatency(ids).catch(vex.fail).finally(() => setTesting(new Set()));
  }

  return { testing, testDelay };
}
