import { useEffect, useState } from "react";
import { api, type Program } from "./api";
import { appName } from "./format";

/** What was last told about a path, so that a screen opens with names. */
const known = new Map<string, Program>();

/** The name and icon of each program in `paths`; until they arrive, the file's name. */
export function useApps(paths: string[]): (path: string) => Program {
  const [, setRead] = useState(0);
  const wanted = JSON.stringify(paths.filter(Boolean).sort());

  useEffect(() => {
    const list: string[] = JSON.parse(wanted);
    if (!list.length) return;
    let gone = false;
    api.appInfo(list).then(
      (apps) => {
        const news = apps.filter((a) => JSON.stringify(known.get(a.path)) !== JSON.stringify(a));
        news.forEach((a) => known.set(a.path, a));
        if (news.length && !gone) setRead((n) => n + 1);
      },
      // The file names stay.
      () => {},
    );
    return () => {
      gone = true;
    };
  }, [wanted]);

  return (path) => known.get(path) ?? { name: appName(path), path, icon: null };
}
