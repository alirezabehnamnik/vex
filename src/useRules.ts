import { useEffect, useState } from "react";
import { api, asError, type AppError, type RuleSet } from "./api";
import type { Vex } from "./store";

export type RulesState = {
  rules: RuleSet;
  /** Null when saved. What is wrong is for the caller to show. */
  save: (patch: Partial<RuleSet>) => Promise<AppError | null>;
};

/** The saved rules, with a change shown at once, so that quick ones build on each other. */
export function useRules(vex: Vex): RulesState {
  const stored = vex.data!.settings.rules;
  const [rules, setRules] = useState<RuleSet>(stored);
  useEffect(() => setRules(stored), [stored]);

  function save(patch: Partial<RuleSet>) {
    const next = { ...rules, ...patch };
    setRules(next);
    vex.setFailure(null);
    return api.saveRules(next).then(
      () => null,
      (e) => {
        setRules(rules);
        return asError(e);
      },
    );
  }
  return { rules, save };
}
