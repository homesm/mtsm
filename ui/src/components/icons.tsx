// The icons: simple line drawings on a 24 × 24 grid, drawn for mtsm, each one path stroked in
// the current text colour.

/** A circle as a path. */
const o = (cx: number, cy: number, r: number) => `M${cx - r} ${cy}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;

const P = {
  // device kinds
  bulb: 'M9 18h6M10 21h4M12 3a6 6 0 0 0-3.6 10.8c.4.3.6.8.6 1.3V16h6v-.9c0-.5.2-1 .6-1.3A6 6 0 0 0 12 3z',
  plug: 'M9 3v4M15 3v4M6 7h12v4a6 6 0 0 1-12 0zM12 17v4',
  switch: `M8 7h8a5 5 0 0 1 0 10H8A5 5 0 0 1 8 7z${o(8, 12, 2.5)}`,
  sensor: `${o(12, 12, 1.6)}M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8`,
  blinds: 'M3 4h18M5 4v12h14V4M5 8h14M5 12h14M12 16v4',
  lock: 'M8 11V8a4 4 0 0 1 8 0v3M6 11h12v9H6zM12 14.5v2',
  unlock: 'M8 11V8a4 4 0 0 1 7.7-1.5M6 11h12v9H6zM12 14.5v2',
  thermostat: `${o(12, 12, 9)}M12 12l3.5-3.5M8 16.5h8`,
  fan: `M12 12c-1-3 0-7 3-7.5 2.5-.4 3 3-1 5.5M12 12c3-1 7 0 7.5 3 .4 2.5-3 3-5.5-1M12 12c1 3 0 7-3 7.5-2.5.4-3-3 1-5.5M12 12c-3 1-7 0-7.5-3-.4-2.5 3-3 5.5 1`,
  bridge: 'M3 14h18v6H3zM7 17h.01M11 17h.01M12 14V9M8.5 7a5 5 0 0 1 7 0M6 4.5a8.5 8.5 0 0 1 12 0',
  chip: 'M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4',
  // readings
  thermometer: `M10 5a2 2 0 0 1 4 0v9.3a4 4 0 1 1-4 0zM12 11v6`,
  droplet: 'M12 3s6 6.5 6 11a6 6 0 0 1-12 0c0-4.5 6-11 6-11z',
  sun: `${o(12, 12, 4)}M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4`,
  gauge: 'M4 17a8 8 0 1 1 16 0M12 17l4-5M3 20h18',
  person: `${o(12, 7, 3.5)}M5 21v-1a7 7 0 0 1 14 0v1`,
  door: 'M6 21V3h10v18M3 21h18M13 12h.01M16 5h3v16',
  bolt: 'M13 2L5 13h6l-1 9 8-11h-6z',
  leaf: 'M5 20c0-9 5-15 15-15 0 10-6 15-14 15M5 20l7-7',
  smoke: 'M4 21h16M8 17c-2-2 1-4 0-6s-1-3 0-5M12 17c-2-2 1-4 0-6s-1-3 0-5M16 17c-2-2 1-4 0-6s-1-3 0-5',
  battery: 'M3 8h15v8H3zM21 11v2M6 11v2',
  dot: o(12, 12, 3),
  // actions and places
  devices: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  plus: 'M12 5v14M5 12h14',
  minus: 'M5 12h14',
  sliders: 'M4 6h9M17 6h3M15 4v4M4 12h3M11 12h9M9 10v4M4 18h11M19 18h1M17 16v4',
  pulse: 'M3 12h4l3-7 4 14 3-7h4',
  back: 'M15 18l-6-6 6-6',
  next: 'M9 6l6 6-6 6',
  down: 'M6 9l6 6 6-6',
  edit: 'M4 20h4L19 9l-4-4L4 16zM14 6l4 4',
  check: 'M5 12.5l4.5 4.5L19 7',
  x: 'M6 6l12 12M18 6L6 18',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6',
  share: 'M12 15V3M7 8l5-5 5 5M5 14v6h14v-6',
  refresh: 'M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z',
  monitor: 'M3 4h18v12H3zM8 20h8M12 16v4',
  eye: `M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z${o(12, 12, 3)}`,
  wifi: 'M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h.01',
  thread: `${o(12, 5, 2)}${o(5, 18, 2)}${o(19, 18, 2)}M11 6.8l-5 9.4M13 6.8l5 9.4M7 18h10`,
  signout: 'M9 4H5v16h4M14 8l4 4-4 4M18 12H9',
  copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
  download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  upload: 'M12 16V5M7 10l5-5 5 5M5 20h14',
  pause: 'M8 5v14M16 5v14',
  play: 'M7 4l13 8-13 8z',
  qr: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2M18 14h2v2M14 18h2v2M18 18v2h2',
  shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z',
  warn: 'M12 3l10 18H2zM12 10v4M12 17.5v.01',
  info: `${o(12, 12, 9)}M12 11v6M12 7.5v.01`,
  key: `${o(7.5, 12, 4)}M11.5 12H21M18 12v3M21 12v2.5`,
  search: `${o(11, 11, 7)}M20 20l-4-4`,
  up: 'M12 19V5M6 11l6-6 6 6',
  dn: 'M12 5v14M6 13l6 6 6-6',
  stop: 'M7 7h10v10H7z',
  power: 'M12 3v8M6.3 6.3a8 8 0 1 0 11.4 0',
  home: 'M3 11l9-7 9 7M5 10v10h14V10M10 20v-5h4v5',
  chat: 'M4 5h16v11H9l-5 4z',
  list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  archive: 'M3 5h18v4H3zM5 9v10h14V9M10 13h4',
  network: `${o(12, 5, 2)}${o(5, 19, 2)}${o(19, 19, 2)}M12 7v5M5 17v-2.5h14V17M12 12v2.5`,
} as const;

export type IconName = keyof typeof P;

export function Icon({ name, size = 20, class: cls }: { name: IconName; size?: number; class?: string }) {
  return (
    <svg class={cls ? `icon ${cls}` : 'icon'} width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d={P[name]} />
    </svg>
  );
}

/** mtsm's mark: three nodes joined. */
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg class="logo" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <rect width="64" height="64" rx="14" fill="var(--brand)" />
      <path d="M32 14v14M32 28l-13 9M32 28l13 9" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" />
      <g fill="#fff">
        <circle cx="32" cy="13" r="6" />
        <circle cx="17" cy="39" r="6" />
        <circle cx="47" cy="39" r="6" />
        <circle cx="32" cy="50" r="4" />
      </g>
    </svg>
  );
}
