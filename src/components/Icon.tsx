const PATHS = {
  home: "M3 11l9-8 9 8v10h-6v-6H9v6H3z",
  servers: "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.1M8 16.5h.1",
  logs: "M5 3h14v18H5zM9 8h6M9 12h6M9 16h4",
  settings: "M12 9a3 3 0 100 6 3 3 0 000-6zM12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M19 5l-3 3M8 16l-3 3",
  moon: "M20 14A8 8 0 0110 4a8 8 0 1010 10z",
  sun: "M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2",
  power: "M12 3v9M7 6.5a8 8 0 1010 0",
  stop: "M7 7l10 10M17 7L7 17",
  plus: "M12 5v14M5 12h14",
  close: "M6 6l12 12M18 6L6 18",
  minimize: "M5 12h14",
  maximize: "M5 5h14v14H5z",
  restore: "M5 9h10v10H5zM9 9V5h10v10h-4",
  trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5",
  gauge: "M4 18a9 9 0 1116 0M12 15l4-5M12 15h.1",
  bolt: "M13 2L4 14h7l-1 8 9-12h-7z",
  refresh: "M20 11a8 8 0 00-14-4l-2 2M4 4v5h5M4 13a8 8 0 0014 4l2-2M20 20v-5h-5",
  refreshAll: "M5 2h14M7 6h10M6 14a7 7 0 0112-2l1 1M19 9v4h-4M18 17a7 7 0 01-12 2l-1-1M5 22v-4h4",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  pencil: "M4 20l4-1L20 7l-3-3L5 16zM14 7l3 3",
  image: "M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M9 9h.1",
  screen: "M3 4h18v12H3zM9 21h6M12 16v5",
  folder: "M3 6h7l2 2h9v11H3z",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  save: "M12 3v12M7 10l5 5 5-5M5 21h14",
  eraser: "M8 20h12M4 15l10-11 6 6-9 10H9z",
  search: "M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l5 5",
  alert: "M12 3l10 17H2zM12 10v4M12 17h.1",
  chevron: "M9 5l7 7-7 7",
  external: "M7 17L17 7M9 7h8v8",
  rules: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4v6M9 14v6",
  usage: "M4 20V11M10 20V4M16 20v-7M2 20h20",
  app: "M4 5h16v14H4zM4 9h16",
  phone: "M7 2h10v20H7zM11 19h2",
  globe: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18",
};

export type IconName = keyof typeof PATHS;

export function Icon({ name, size }: { name: IconName; size?: number }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true" style={size ? { width: size, height: size } : undefined}>
      <path d={PATHS[name]} />
    </svg>
  );
}
