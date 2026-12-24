// What a browser does that a desktop window does not.

const FIELDS = "input:not([type=checkbox]), textarea";
/** Reload, caret browsing and find. */
const KEYS = ["F3", "F5", "F7"];
/** With Ctrl: reload, print, find, downloads, page source and save. */
const WITH_CTRL = ["KeyR", "KeyP", "KeyF", "KeyG", "KeyJ", "KeyU", "KeyS"];

/** Returns how to undo it. */
export function desktop(): () => void {
  const menu = (e: Event) => {
    if (!(e.target instanceof Element && e.target.closest(FIELDS))) e.preventDefault();
  };
  // By `code`, so that a Persian keyboard changes nothing.
  const keys = (e: KeyboardEvent) => {
    if (KEYS.includes(e.code) || (e.ctrlKey && !e.altKey && WITH_CTRL.includes(e.code))) e.preventDefault();
  };
  document.addEventListener("contextmenu", menu);
  document.addEventListener("keydown", keys);
  return () => {
    document.removeEventListener("contextmenu", menu);
    document.removeEventListener("keydown", keys);
  };
}
