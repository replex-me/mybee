const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Zero-XSS DOM helper: never assigns innerHTML/outerHTML/style attribute strings.
 * Sets form properties (`value`, `checked`, `selected`, `disabled`) directly on DOM nodes.
 */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  let hasValue = false;
  let pendingValue = "";
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "value") {
      hasValue = true;
      pendingValue = v == null ? "" : String(v);
      continue;
    }
    if (k === "checked") {
      node.checked = Boolean(v);
      continue;
    }
    if (k === "selected") {
      node.selected = Boolean(v);
      continue;
    }
    if (k === "disabled") {
      node.disabled = Boolean(v);
      continue;
    }
    if (k === "hidden") {
      node.hidden = Boolean(v);
      continue;
    }
    if (k === "style" || k === "innerHTML" || k === "outerHTML") {
      continue;
    }
    if (v == null || v === false) continue;
    if (k === "className" || k === "class") node.className = String(v);
    else if (k === "textContent" || k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (typeof v === "boolean") {
      if (v) node.setAttribute(k, "");
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const ch of children.flat(Infinity)) {
    if (ch == null || ch === false) continue;
    node.appendChild(typeof ch === "string" || typeof ch === "number" ? document.createTextNode(String(ch)) : ch);
  }
  if (hasValue) {
    node.value = pendingValue;
  }
  return node;
}

export function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false || k === "style") continue;
    const attrName = k === "className" ? "class" : k;
    node.setAttribute(attrName, String(v));
  }
  for (const ch of children.flat(Infinity)) {
    if (ch != null && ch !== false) {
      node.appendChild(typeof ch === "string" || typeof ch === "number" ? document.createTextNode(String(ch)) : ch);
    }
  }
  return node;
}

export function icon(name, size = 16) {
  const s = svgEl("svg", {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.8,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  const add = (...nodes) => {
    for (const n of nodes) s.appendChild(n);
    return s;
  };
  switch (name) {
    case "home":
      return add(svgEl("path", { d: "M3 10.5L12 3l9 7.5" }), svgEl("path", { d: "M5 9.5V20h14V9.5" }));
    case "plus":
      return add(svgEl("path", { d: "M12 5v14M5 12h14" }));
    case "spark":
      return add(svgEl("path", { d: "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z" }));
    case "memory":
      return add(svgEl("path", { d: "M9 6a3 3 0 0 0-3 3v6a3 3 0 0 0 3 3h1V6H9zM15 6a3 3 0 0 1 3 3v6a3 3 0 0 1-3 3h-1V6h1z" }));
    case "repeat":
      return add(
        svgEl("path", { d: "M17 2l4 4-4 4" }),
        svgEl("path", { d: "M3 11V9a4 4 0 0 1 4-4h14" }),
        svgEl("path", { d: "M7 22l-4-4 4-4" }),
        svgEl("path", { d: "M21 13v2a4 4 0 0 1-4 4H3" }),
      );
    case "shield":
      return add(svgEl("path", { d: "M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" }));
    case "settings":
      return add(
        svgEl("circle", { cx: 12, cy: 12, r: 3 }),
        svgEl("path", {
          d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1 1.41 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z",
        }),
      );
    case "moon":
      return add(svgEl("path", { d: "M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z" }));
    case "sun":
      return add(
        svgEl("circle", { cx: 12, cy: 12, r: 4 }),
        svgEl("path", { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }),
      );
    case "mic":
      return add(svgEl("rect", { x: 9, y: 2, width: 6, height: 11, rx: 3 }), svgEl("path", { d: "M5 10v1a7 7 0 0 0 14 0v-1M12 18v4M8 22h8" }));
    case "send":
      return add(svgEl("path", { d: "M12 19V5M6 11l6-6 6 6" }));
    case "arrowRight":
      return add(svgEl("path", { d: "M5 12h14M13 6l6 6-6 6" }));
    case "arrowLeft":
      return add(svgEl("path", { d: "M19 12H5M11 6l-6 6 6 6" }));
    case "chevronDown":
      return add(svgEl("path", { d: "M6 9l6 6 6-6" }));
    case "chevronRight":
      return add(svgEl("path", { d: "M9 6l6 6-6 6" }));
    case "globe":
      return add(svgEl("circle", { cx: 12, cy: 12, r: 9 }), svgEl("path", { d: "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }));
    case "mail":
      return add(svgEl("rect", { x: 3, y: 5, width: 18, height: 14, rx: 2 }), svgEl("path", { d: "M3 7l9 6 9-6" }));
    case "undo":
      return add(svgEl("path", { d: "M9 14L4 9l5-5" }), svgEl("path", { d: "M4 9h10.5a5.5 5.5 0 0 1 0 11H11" }));
    case "lock":
      return add(svgEl("rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }), svgEl("path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }));
    case "check":
      return add(svgEl("path", { d: "M5 13l4 4L19 7" }));
    case "close":
      return add(svgEl("path", { d: "M6 6l12 12M18 6L6 18" }));
    case "edit":
      return add(svgEl("path", { d: "M12 20h9" }), svgEl("path", { d: "M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" }));
    case "play":
      return add(svgEl("path", { d: "M7 5l12 7-12 7V5z" }));
    case "menu":
      return add(svgEl("path", { d: "M4 7h16M4 12h16M4 17h16" }));
    case "search":
      return add(svgEl("circle", { cx: 11, cy: 11, r: 7 }), svgEl("path", { d: "M20 20l-3.5-3.5" }));
    case "filter":
      return add(svgEl("path", { d: "M4 5h16l-6 7v5l-4 2v-7L4 5z" }));
    case "calendar":
      return add(svgEl("rect", { x: 3, y: 4, width: 18, height: 17, rx: 2 }), svgEl("path", { d: "M16 2v4M8 2v4M3 10h18" }));
    case "wifi":
      return add(svgEl("path", { d: "M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0" }), svgEl("circle", { cx: 12, cy: 19, r: 1, fill: "currentColor" }));
    case "refresh":
      return add(svgEl("path", { d: "M21 12a9 9 0 1 1-2.64-6.36" }), svgEl("path", { d: "M21 3v6h-6" }));
    case "stop":
      return add(svgEl("rect", { x: 6, y: 6, width: 12, height: 12, rx: 2, fill: "currentColor" }));
    case "trash":
      return add(svgEl("path", { d: "M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14" }));
    case "server":
      return add(
        svgEl("rect", { x: 3, y: 4, width: 18, height: 7, rx: 2 }),
        svgEl("rect", { x: 3, y: 13, width: 18, height: 7, rx: 2 }),
        svgEl("circle", { cx: 7, cy: 7.5, r: 1, fill: "currentColor" }),
        svgEl("circle", { cx: 7, cy: 16.5, r: 1, fill: "currentColor" }),
      );
    case "file":
      return add(svgEl("path", { d: "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" }), svgEl("path", { d: "M14 3v5h5" }));
    case "terminal":
      return add(svgEl("rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }), svgEl("path", { d: "M7 9l4 3-4 3M13 15h4" }));
    case "external":
      return add(svgEl("path", { d: "M14 3h7v7M10 14L21 3M21 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5" }));
    case "copy":
      return add(svgEl("rect", { x: 9, y: 9, width: 12, height: 12, rx: 2 }), svgEl("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }));
    default:
      return add(svgEl("circle", { cx: 12, cy: 12, r: 5 }));
  }
}

export function channelMark(channel, size = 16) {
  if (channel === "telegram") {
    return svgEl(
      "svg",
      { width: size, height: size, viewBox: "0 0 24 24", "aria-hidden": "true" },
      svgEl("rect", { width: 24, height: 24, rx: 6, fill: "#229ED9" }),
      svgEl("path", { d: "M17.5 7.2L6.6 11.4c-.7.3-.7.8-.1 1l2.8.9 6.5-4.1c.3-.2.6-.1.3.1l-5.3 4.8-.2 2.9c.3 0 .5-.1.7-.3l1.7-1.6 3.5 2.6c.6.3 1.1.2 1.2-.6l1.8-8.7c.2-.9-.3-1.3-1-.9z", fill: "#fff" }),
    );
  }
  if (channel === "slack") {
    return svgEl(
      "svg",
      { width: size, height: size, viewBox: "0 0 24 24", "aria-hidden": "true" },
      svgEl("rect", { width: 24, height: 24, rx: 6, fill: "#4A154B" }),
      svgEl("path", { d: "M8 14a1.5 1.5 0 1 1-1.5-1.5H8V14zm.8 0a1.5 1.5 0 0 1 3 0v4a1.5 1.5 0 1 1-3 0v-4zM10 8a1.5 1.5 0 1 1 1.5-1.5V8H10zm0 .8a1.5 1.5 0 0 1 0 3H6a1.5 1.5 0 1 1 0-3h4zM16 10a1.5 1.5 0 1 1 1.5 1.5H16V10zm-.8 0a1.5 1.5 0 0 1-3 0V6a1.5 1.5 0 1 1 3 0v4zM14 16a1.5 1.5 0 1 1-1.5 1.5V16H14zm0-.8a1.5 1.5 0 0 1 0-3h4a1.5 1.5 0 1 1 0 3h-4z", fill: "#fff" }),
    );
  }
  if (channel === "discord") {
    return svgEl(
      "svg",
      { width: size, height: size, viewBox: "0 0 24 24", "aria-hidden": "true" },
      svgEl("rect", { width: 24, height: 24, rx: 6, fill: "#5865F2" }),
      svgEl("path", { d: "M17.5 8.2a11 11 0 0 0-2.7-.8l-.3.7a10 10 0 0 0-5 0l-.3-.7a11 11 0 0 0-2.7.8C5 10.6 4.6 13 4.8 15.3c1.1.8 2.2 1.3 3.3 1.7l.7-1.1a7 7 0 0 1-1.1-.5l.3-.2c2.1 1 4.4 1 6.5 0l.3.2c-.4.2-.7.4-1.1.5l.7 1.1c1.1-.4 2.2-.9 3.3-1.7.3-2.6-.4-5-1.7-7.1zM9.8 13.7c-.6 0-1.1-.6-1.1-1.3s.5-1.3 1.1-1.3 1.1.6 1.1 1.3-.5 1.3-1.1 1.3zm4.4 0c-.6 0-1.1-.6-1.1-1.3s.5-1.3 1.1-1.3 1.1.6 1.1 1.3-.5 1.3-1.1 1.3z", fill: "#fff" }),
    );
  }
  if (channel === "whatsapp") {
    return svgEl(
      "svg",
      { width: size, height: size, viewBox: "0 0 24 24", "aria-hidden": "true" },
      svgEl("rect", { width: 24, height: 24, rx: 6, fill: "#15803D" }),
      svgEl("path", { d: "M12 5.5a6.5 6.5 0 0 0-5.6 9.8L5.5 18.5l3.3-.9A6.5 6.5 0 1 0 12 5.5zm3.3 9.1c-.2.4-.9.7-1.3.7-.3 0-.8 0-1.3-.2-1.9-.7-3.2-2.6-3.3-2.8-.1-.2-.8-1-.8-2s.5-1.4.7-1.6c.2-.2.4-.2.6-.2h.4c.1 0 .3 0 .4.4.2.4.6 1.4.6 1.5.1.1 0 .3-.1.4l-.3.3c-.1.1-.2.2-.1.4.2.3.7 1.2 1.5 1.9 1 .8 1.8 1.1 2.1 1.2.2.1.4.1.5-.1l.6-.7c.1-.2.3-.1.5-.1l1.5.7c.2.1.3.2.3.3.1.2.1.7-.1 1z", fill: "#fff" }),
    );
  }
  return svgEl(
    "svg",
    { width: size, height: size, viewBox: "0 0 24 24", "aria-hidden": "true" },
    svgEl("rect", { width: 24, height: 24, rx: 6, fill: "#1E40AF" }),
    svgEl("rect", { x: 6, y: 7, width: 12, height: 10, rx: 2, fill: "none", stroke: "#fff", "stroke-width": 1.8 }),
    svgEl("path", { d: "M6 9l6 4 6-4", fill: "none", stroke: "#fff", "stroke-width": 1.8 }),
  );
}

export function progressSvg(pct, trackClass = "grace-svg-track", fillClass = "grace-svg-fill", height = 6, svgClass = "grace-svg") {
  const clamped = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  return svgEl(
    "svg",
    { className: svgClass, viewBox: `0 0 100 ${height}`, preserveAspectRatio: "none", "aria-hidden": "true" },
    svgEl("rect", { x: 0, y: 0, width: 100, height, className: trackClass }),
    svgEl("rect", { x: 0, y: 0, width: clamped, height, className: fillClass }),
  );
}
