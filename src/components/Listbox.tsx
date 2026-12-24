import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { Icon } from "./Icon";

type Props<T extends string> = {
  label: string;
  value: T;
  options: readonly { value: T; label: string }[];
  disabled?: boolean;
  onChange: (value: T) => void;
};

export function Listbox<T extends string>({ label, value, options, disabled, onChange }: Props<T>) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const list = useRef<HTMLUListElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const id = useId();
  const chosen = options.findIndex((o) => o.value === value);

  useEffect(() => {
    if (open) list.current?.focus({ preventScroll: true });
  }, [open]);

  // Keeps the popup on the screen: moved sideways if it sticks out, and above the button if there is more room there.
  useLayoutEffect(() => {
    const ul = list.current;
    if (!ul) return;
    const room = document.documentElement.clientWidth;
    const { left, right } = ul.getBoundingClientRect();
    const shift = Math.max(8 - left, 0) || Math.min(room - 8 - right, 0);
    if (shift) ul.style.transform = `translateX(${shift}px)`;
    // What scrolls around it ends above the phone's bottom bar.
    const view = ul.closest("main, dialog")?.getBoundingClientRect() ?? { top: 0, bottom: document.documentElement.clientHeight };
    const box = ul.parentElement!.getBoundingClientRect();
    const below = view.bottom - box.bottom - 12;
    const above = box.top - view.top - 12;
    const up = ul.scrollHeight > below && above > below;
    if (up) Object.assign(ul.style, { top: "auto", bottom: "calc(100% + 4px)" });
    ul.style.maxHeight = `${Math.max(up ? above : below, 96)}px`;
  }, [open]);

  useEffect(() => {
    if (open) list.current?.children[active]?.scrollIntoView?.({ block: "nearest" });
  }, [open, active]);

  function show() {
    setActive(Math.max(chosen, 0));
    setOpen(true);
  }

  function close() {
    setOpen(false);
    button.current?.focus();
  }

  function pick(index: number) {
    close();
    if (options[index].value !== value) onChange(options[index].value);
  }

  function key(e: KeyboardEvent) {
    const last = options.length - 1;
    const to = { ArrowDown: Math.min(active + 1, last), ArrowUp: Math.max(active - 1, 0), Home: 0, End: last }[e.key];
    if (to !== undefined) setActive(to);
    else if (e.key === "Enter" || e.key === " ") pick(active);
    else if (e.key === "Escape") close();
    else if (e.key === "Tab") return setOpen(false);
    else return;
    e.preventDefault();
    e.stopPropagation();
  }

  return (
    <div className="listbox">
      <button
        ref={button}
        type="button"
        className="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={`${label}: ${options[chosen]?.label ?? ""}`}
        disabled={disabled}
        onClick={() => (open ? close() : show())}
        onKeyDown={(e) => {
          if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
          e.preventDefault();
          show();
        }}
      >
        <span>{options[chosen]?.label}</span>
        <Icon name="chevron" size={14} />
      </button>
      {open && (
        <ul
          ref={list}
          role="listbox"
          tabIndex={-1}
          aria-label={label}
          aria-activedescendant={`${id}-${active}`}
          onKeyDown={key}
          onBlur={(e) => e.relatedTarget !== button.current && setOpen(false)}
        >
          {options.map((o, i) => (
            <li
              key={o.value}
              id={`${id}-${i}`}
              role="option"
              aria-selected={o.value === value}
              className={i === active ? "active" : undefined}
              onPointerMove={() => setActive(i)}
              // Keeps the focus, so that the click is not lost to the blur.
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick(i)}
            >
              <span dir="auto">{o.label}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
