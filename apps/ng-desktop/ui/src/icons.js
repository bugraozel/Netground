/**
 * Pure-DOM Lucide-style SVG icon factories for Netground desktop UI.
 * Builds SVG elements exclusively via `document.createElementNS` (no raw HTML strings).
 */

const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_DEFS = Object.freeze({
  "star": [
    ["path", { d: "M12 2 15 8.5 22 9.5 17 14.5 18.2 22 12 18.5 5.8 22 7 14.5 2 9.5 9 8.5Z" }],
  ],
  "shield": [
    ["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }],
  ],
  "shield-check": [
    ["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }],
    ["path", { d: "m9 12 2 2 4-4" }],
  ],
  "shield-alert": [
    ["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }],
    ["path", { d: "M12 8v4" }],
    ["path", { d: "M12 16h.01" }],
  ],
  "shield-x": [
    ["path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }],
    ["path", { d: "m14.5 9.5-5 5" }],
    ["path", { d: "m9.5 9.5 5 5" }],
  ],
  "lock": [
    ["rect", { x: "3", y: "11", width: "18", height: "11", rx: "2" }],
    ["path", { d: "M7 11V7a5 5 0 0 1 10 0v4" }],
  ],
  "unlock": [
    ["rect", { x: "3", y: "11", width: "18", height: "11", rx: "2" }],
    ["path", { d: "M7 11V7a5 5 0 0 1 9.9-1" }],
  ],
  "key": [
    ["circle", { cx: "7.5", cy: "15.5", r: "5.5" }],
    ["path", { d: "m21 2-9.6 9.6" }],
    ["path", { d: "m15.5 7.5 3 3L22 7l-3-3" }],
  ],
  "hash": [
    ["line", { x1: "4", y1: "9", x2: "20", y2: "9" }],
    ["line", { x1: "4", y1: "15", x2: "20", y2: "15" }],
    ["line", { x1: "10", y1: "3", x2: "8", y2: "21" }],
    ["line", { x1: "16", y1: "3", x2: "14", y2: "21" }],
  ],
  "folder": [
    ["path", { d: "M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z" }],
  ],
  "folder-open": [
    ["path", { d: "m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2" }],
  ],
  "file-code": [
    ["path", { d: "M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" }],
    ["polyline", { points: "14 2 14 8 20 8" }],
    ["path", { d: "m10 13-2 2 2 2" }],
    ["path", { d: "m14 17 2-2-2-2" }],
  ],
  "file-text": [
    ["path", { d: "M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" }],
    ["polyline", { points: "14 2 14 8 20 8" }],
    ["line", { x1: "16", y1: "13", x2: "8", y2: "13" }],
    ["line", { x1: "16", y1: "17", x2: "8", y2: "17" }],
  ],
  "code": [
    ["polyline", { points: "16 18 22 12 16 6" }],
    ["polyline", { points: "8 6 2 12 8 18" }],
  ],
  "git-commit": [
    ["circle", { cx: "12", cy: "12", r: "3" }],
    ["line", { x1: "3", y1: "12", x2: "9", y2: "12" }],
    ["line", { x1: "15", y1: "12", x2: "21", y2: "12" }],
  ],
  "git-branch": [
    ["line", { x1: "6", y1: "3", x2: "6", y2: "15" }],
    ["circle", { cx: "18", cy: "6", r: "3" }],
    ["circle", { cx: "6", cy: "18", r: "3" }],
    ["path", { d: "M18 9a9 9 0 0 1-9 9" }],
  ],
  "git-compare": [
    ["circle", { cx: "18", cy: "18", r: "3" }],
    ["circle", { cx: "6", cy: "6", r: "3" }],
    ["path", { d: "M13 6h3a2 2 0 0 1 2 2v7" }],
    ["path", { d: "M11 18H8a2 2 0 0 1-2-2V9" }],
  ],
  "message-square": [
    ["path", { d: "M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" }],
  ],
  "archive": [
    ["rect", { x: "2", y: "3", width: "20", height: "5", rx: "1" }],
    ["path", { d: "M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8" }],
    ["path", { d: "M10 12h4" }],
  ],
  "database": [
    ["ellipse", { cx: "12", cy: "5", rx: "9", ry: "3" }],
    ["path", { d: "M3 5v14a9 3 0 0 0 18 0V5" }],
    ["path", { d: "M3 12a9 3 0 0 0 18 0" }],
  ],
  "moon": [["path", { d: "M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10Z" }]],
  "bell-off": [
    ["path", { d: "M3 3l18 18M6 7v3c0 4-2 5-3 7h14M10 21h4M9 4a6 6 0 0 1 9 5v2l1 3" }],
  ],
  "search": [
    ["circle", { cx: "11", cy: "11", r: "8" }],
    ["path", { d: "m21 21-4.3-4.3" }],
  ],
  "settings": [
    ["circle", { cx: "12", cy: "12", r: "3" }],
    ["path", { d: "M12 2v2" }],
    ["path", { d: "M12 20v2" }],
    ["path", { d: "m4.93 4.93 1.41 1.41" }],
    ["path", { d: "m17.66 17.66 1.41 1.41" }],
    ["path", { d: "M2 12h2" }],
    ["path", { d: "M20 12h2" }],
    ["path", { d: "m6.34 17.66-1.41 1.41" }],
    ["path", { d: "m19.07 4.93-1.41 1.41" }],
  ],
  "cpu": [
    ["rect", { x: "4", y: "4", width: "16", height: "16", rx: "2" }],
    ["rect", { x: "9", y: "9", width: "6", height: "6" }],
    ["path", { d: "M15 2v2" }],
    ["path", { d: "M15 20v2" }],
    ["path", { d: "M2 15h2" }],
    ["path", { d: "M2 9h2" }],
    ["path", { d: "M20 15h2" }],
    ["path", { d: "M20 9h2" }],
    ["path", { d: "M9 2v2" }],
    ["path", { d: "M9 20v2" }],
  ],
  "sparkles": [
    ["path", { d: "m12 3-1.9 5.8L4.3 10.7l5.8 1.9L12 18.4l1.9-5.8 5.8-1.9-5.8-1.9L12 3z" }],
    ["path", { d: "M5 3v4" }],
    ["path", { d: "M3 5h4" }],
    ["path", { d: "M19 17v4" }],
    ["path", { d: "M17 19h4" }],
  ],
  "bot": [
    ["path", { d: "M12 8V4H8" }],
    ["rect", { x: "4", y: "8", width: "16", height: "12", rx: "2" }],
    ["path", { d: "M2 14h2" }],
    ["path", { d: "M20 14h2" }],
    ["path", { d: "M9 13v2" }],
    ["path", { d: "M15 13v2" }],
  ],
  "terminal": [
    ["polyline", { points: "4 17 10 11 4 5" }],
    ["line", { x1: "12", y1: "19", x2: "20", y2: "19" }],
  ],
  "users": [
    ["path", { d: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" }],
    ["circle", { cx: "9", cy: "7", r: "4" }],
    ["path", { d: "M22 21v-2a4 4 0 0 0-3-3.87" }],
    ["path", { d: "M16 3.13a4 4 0 0 1 0 7.75" }],
  ],
  "user": [
    ["path", { d: "M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2" }],
    ["circle", { cx: "12", cy: "7", r: "4" }],
  ],
  "user-plus": [
    ["path", { d: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" }],
    ["circle", { cx: "9", cy: "7", r: "4" }],
    ["line", { x1: "19", y1: "8", x2: "19", y2: "14" }],
    ["line", { x1: "22", y1: "11", x2: "16", y2: "11" }],
  ],
  "user-minus": [
    ["path", { d: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" }],
    ["circle", { cx: "9", cy: "7", r: "4" }],
    ["line", { x1: "22", y1: "11", x2: "16", y2: "11" }],
  ],
  "refresh": [
    ["path", { d: "M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" }],
    ["path", { d: "M21 3v5h-5" }],
    ["path", { d: "M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" }],
    ["path", { d: "M8 16H3v5" }],
  ],
  "download": [
    ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
    ["polyline", { points: "7 10 12 15 17 10" }],
    ["line", { x1: "12", y1: "15", x2: "12", y2: "3" }],
  ],
  "upload": [
    ["path", { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }],
    ["polyline", { points: "17 8 12 3 7 8" }],
    ["line", { x1: "12", y1: "3", x2: "12", y2: "15" }],
  ],
  "plus": [
    ["line", { x1: "12", y1: "5", x2: "12", y2: "19" }],
    ["line", { x1: "5", y1: "12", x2: "19", y2: "12" }],
  ],
  "x": [
    ["line", { x1: "18", y1: "6", x2: "6", y2: "18" }],
    ["line", { x1: "6", y1: "6", x2: "18", y2: "18" }],
  ],
  "check": [
    ["polyline", { points: "20 6 9 17 4 12" }],
  ],
  "check-circle": [
    ["circle", { cx: "12", cy: "12", r: "10" }],
    ["path", { d: "m9 12 2 2 4-4" }],
  ],
  "alert-triangle": [
    ["path", { d: "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" }],
    ["path", { d: "M12 9v4" }],
    ["path", { d: "M12 17h.01" }],
  ],
  "x-circle": [
    ["circle", { cx: "12", cy: "12", r: "10" }],
    ["path", { d: "m15 9-6 6" }],
    ["path", { d: "m9 9 6 6" }],
  ],
  "chevron-right": [
    ["polyline", { points: "9 18 15 12 9 6" }],
  ],
  "chevron-down": [
    ["polyline", { points: "6 9 12 15 18 9" }],
  ],
  "copy": [
    ["rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" }],
    ["path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }],
  ],
  "panel-right": [
    ["rect", { x: "3", y: "3", width: "18", height: "18", rx: "2" }],
    ["line", { x1: "15", y1: "3", x2: "15", y2: "21" }],
  ],
  "panel-right-close": [
    ["rect", { x: "3", y: "3", width: "18", height: "18", rx: "2" }],
    ["line", { x1: "15", y1: "3", x2: "15", y2: "21" }],
    ["path", { d: "m8 9 3 3-3 3" }],
  ],
  "send": [
    ["line", { x1: "22", y1: "2", x2: "11", y2: "13" }],
    ["polygon", { points: "22 2 15 22 11 13 2 9 22 2" }],
  ],
  "like": [
    ["path", { d: "M7 10H3v11h4zM7 10l5-8c2 0 3 1 3 3l-1 4h5a2 2 0 0 1 2 2.5l-2 8a2 2 0 0 1-2 1.5H7" }],
  ],
  "heart": [
    ["path", { d: "M12 21 4 13C-2 6 6-1 12 6c6-7 14 0 8 7z" }],
  ],
  "celebrate": [
    ["path", { d: "m3 21 5-14 9 9zM6 13l5 5m2-11 2-4m2 8 5-1m-6-2 4-4M9 3h1m10 12h1" }],
  ],
  "eye": [
    ["path", { d: "M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" }],
    ["circle", { cx: "12", cy: "12", r: "3" }],
  ],
  "clock": [
    ["circle", { cx: "12", cy: "12", r: "10" }],
    ["polyline", { points: "12 6 12 12 16 14" }],
  ],
  "history": [
    ["path", { d: "M3 12a9 9 0 1 0 2.64-6.36L3 8" }],
    ["path", { d: "M3 3v5h5" }],
    ["path", { d: "M12 7v5l3 2" }],
  ],
  "layers": [
    ["polygon", { points: "12 2 2 7 12 12 22 7 12 2" }],
    ["polyline", { points: "2 17 12 22 22 17" }],
    ["polyline", { points: "2 12 12 17 22 12" }],
  ],
  "server": [
    ["rect", { x: "2", y: "2", width: "20", height: "8", rx: "2" }],
    ["rect", { x: "2", y: "14", width: "20", height: "8", rx: "2" }],
    ["line", { x1: "6", y1: "6", x2: "6.01", y2: "6" }],
    ["line", { x1: "6", y1: "18", x2: "6.01", y2: "18" }],
  ],
  "arrow-right": [
    ["line", { x1: "5", y1: "12", x2: "19", y2: "12" }],
    ["polyline", { points: "12 5 19 12 12 19" }],
  ],
  "columns": [
    ["rect", { x: "3", y: "3", width: "18", height: "18", rx: "2" }],
    ["line", { x1: "12", y1: "3", x2: "12", y2: "21" }],
  ],
  "info": [
    ["circle", { cx: "12", cy: "12", r: "10" }],
    ["line", { x1: "12", y1: "16", x2: "12", y2: "12" }],
    ["line", { x1: "12", y1: "8", x2: "12.01", y2: "8" }],
  ],
});

const FALLBACK_DEF = [
  ["rect", { x: "4", y: "4", width: "16", height: "16", rx: "3" }],
];

/** List of all supported icon names. */
export const ICON_NAMES = Object.freeze(Object.keys(ICON_DEFS));

/** Returns true when `name` matches a registered SVG icon. */
export function hasIcon(name) {
  return Object.prototype.hasOwnProperty.call(ICON_DEFS, name);
}

/**
 * Create a crisp inline SVG element without HTML strings.
 *
 * @param {string} name
 * @param {{ size?: number, className?: string, strokeWidth?: number, title?: string }} [options]
 * @returns {SVGSVGElement}
 */
export function createIcon(name, options = {}) {
  const { size = 16, className = "", strokeWidth = 1.75, title = "" } = options;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", String(strokeWidth));
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("class", className ? `ng-icon ${className}` : "ng-icon");

  if (title) {
    svg.setAttribute("role", "img");
    const titleEl = document.createElementNS(SVG_NS, "title");
    titleEl.textContent = title;
    svg.appendChild(titleEl);
  } else {
    svg.setAttribute("aria-hidden", "true");
  }

  const shapes = hasIcon(name) ? ICON_DEFS[name] : FALLBACK_DEF;
  for (const [tag, attrs] of shapes) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) {
      el.setAttribute(key, String(value));
    }
    svg.appendChild(el);
  }
  return svg;
}
