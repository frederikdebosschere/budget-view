"use strict";

// 2026 in review: a tap-through story over the same encrypted data.json the
// main viewer reads. This repo is public, so no amount, merchant or category
// may be written here; every figure is worked out after decryption.

const YEAR = "2026";
const STORAGE_KEY = "budget-view-passphrase"; // shared with ../app.js
const DATA_URL = "../data.json";
const SMALL = 15;
const SLIDE_MS = 9000;

const euro = new Intl.NumberFormat("nl-BE", { style: "currency", currency: "EUR", maximumFractionDigits: 0 });
const money = (v) => euro.format(v);
const sum = (list) => list.reduce((s, t) => s + t.amount, 0);
const percent = (part, whole) => (whole > 0 ? Math.round((part / whole) * 100) : 0) + "%";

function median(values) {
  const s = [...values].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

function groupBy(list, key) {
  const m = new Map();
  for (const t of list) {
    const k = key(t);
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(t);
  }
  return m;
}

const monthName = (ym, style = "long") =>
  new Date(`${ym}-15T12:00:00Z`).toLocaleDateString("en-GB", { month: style, timeZone: "UTC" });

// ---------------------------------------------------------------------------
// Decryption: keep in step with ../app.js and SnapshotCrypto.swift (INV-20).
// ---------------------------------------------------------------------------

function b64ToBytes(b64) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function validateEnvelope(env) {
  if (!env || env.v !== 1 || env.kdf !== "PBKDF2-SHA256") throw new Error("Unsupported data. Update the viewer.");
  if (!Number.isInteger(env.iterations) || env.iterations < 100000 || env.iterations > 5000000) {
    throw new Error("Published data has an unsafe iteration count.");
  }
  for (const k of ["salt", "nonce", "ct"]) {
    if (typeof env[k] !== "string" || !env[k]) throw new Error(`Published data is missing ${k}.`);
  }
  if (b64ToBytes(env.salt).length < 16 || b64ToBytes(env.nonce).length !== 12) {
    throw new Error("Published data has a bad salt or nonce.");
  }
}

async function decryptEnvelope(env, passphrase) {
  validateEnvelope(env);
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: b64ToBytes(env.salt), iterations: env.iterations, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBytes(env.nonce) }, key, b64ToBytes(env.ct));
  return JSON.parse(new TextDecoder().decode(plain));
}

// Friendlier names for some places. names.json is encrypted with the id of one
// of the categories, which only the unlocked data contains; without a match the
// story simply shows the names as published.
async function loadNames(categories) {
  const res = await fetch("names.json", { cache: "no-store" });
  if (!res.ok) return [];
  const file = await res.json();
  for (const { id } of categories) {
    const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`review-names:${id.toUpperCase()}`));
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    try {
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBytes(file.iv) }, key, b64ToBytes(file.ct));
      return JSON.parse(new TextDecoder().decode(plain));
    } catch { /* not this category */ }
  }
  return [];
}

function applyNames(data, rules) {
  const rename = (t) => {
    const label = t.description.toLowerCase();
    const rule = rules.find((r) => label.startsWith(r.starts));
    return rule ? { ...t, description: rule.name } : t;
  };
  return { ...data, transactions: data.transactions.map(rename) };
}

// ---------------------------------------------------------------------------
// Analysis: totals follow budget months, like the app.
// ---------------------------------------------------------------------------

function analyse(data) {
  const cats = new Map(data.categories.map((c) => [c.id, c]));
  const describe = (id) => {
    const c = cats.get(id);
    return c ? { name: c.name, color: c.color, icon: c.iconPNG } : { name: "Uncategorised", color: "#93979f" };
  };
  const all = data.transactions.filter((t) => t.budgetMonth.startsWith(YEAR));
  const expenses = all.filter((t) => t.type === "expense");
  if (!expenses.length) throw new Error(`No ${YEAR} expenses in the published data.`);
  const months = [...new Set(all.map((t) => t.budgetMonth))].sort();
  const inMonths = (list) => months.map((m) => sum(list.filter((t) => t.budgetMonth === m)));

  const income = sum(all.filter((t) => t.type === "income"));
  const spent = sum(expenses);
  const savings = all.filter((t) => t.type === "savings");
  const direction = (t) => cats.get(t.mainCategoryID)?.direction;
  // "out" is named from the current account: money out of it is money saved.
  const saved = sum(savings.filter((t) => direction(t) === "out")) - sum(savings.filter((t) => direction(t) === "in"));

  const categories = [...groupBy(expenses, (t) => t.mainCategoryID ?? "")]
    .map(([id, list]) => ({ id, ...describe(id), total: sum(list), list }))
    .sort((a, b) => b.total - a.total);

  const topSubs = [...groupBy(categories[0].list.filter((t) => t.subCategoryID), (t) => t.subCategoryID)]
    .map(([id, list]) => {
      const sub = cats.get(categories[0].id)?.subcategories.find((s) => s.id === id);
      return { name: sub?.name, color: categories[0].color, icon: sub?.iconPNG ?? categories[0].icon, total: sum(list) };
    })
    .filter((s) => s.name)
    .sort((a, b) => b.total - a.total);

  const perMonth = inMonths(expenses);
  const typical = median(perMonth);
  const odd = perMonth.reduce((best, v, i) => (Math.abs(v - typical) > Math.abs(perMonth[best] - typical) ? i : best), 0);
  const causes = categories
    .map((c) => {
      const values = inMonths(c.list);
      return { ...c, total: values[odd], extra: values[odd] - median(values) };
    })
    .sort((a, b) => b.extra - a.extra);
  const cause = perMonth[odd] > typical && causes[0].extra > 0 ? causes[0] : null;
  const withdrawn = sum(savings.filter((t) => direction(t) === "in" && t.budgetMonth === months[odd]));

  // Labels look like "Shop — City"; spelling and city vary, so the part before
  // the dash, ignoring case, is the closest thing to one place.
  const placeName = (t) => t.description.split(" — ")[0].trim();
  const places = [...groupBy(expenses, (t) => placeName(t).toLowerCase()).values()].map((list) => ({
    name: placeName(list[0]),
    visits: list.length,
    total: sum(list),
    months: new Set(list.map((t) => t.budgetMonth)).size,
    // A place can be filed under several categories; show its usual one.
    category: describe([...groupBy(list, (t) => t.mainCategoryID)].sort((a, b) => b[1].length - a[1].length)[0][0]),
    list,
  }));
  const regulars = [...places].sort((a, b) => b.visits - a.visits).slice(0, 10);
  // Something paid in three or more months is a bill, not a big purchase.
  const biggest = places
    .filter((p) => p.months < 3)
    .flatMap((p) => p.list.map((t) => ({ name: p.name, amount: t.amount, date: t.date, category: describe(t.mainCategoryID) })))
    .sort((a, b) => b.amount - a.amount)
    .slice(0, 5);

  const weekdays = Array(7).fill(0);
  for (const t of expenses) weekdays[(new Date(`${t.date}T12:00:00Z`).getUTCDay() + 6) % 7]++;

  const small = expenses.filter((t) => t.amount < SMALL);
  return {
    months, income, spent, saved, categories, topSub: topSubs[0], perMonth, typical, odd, cause, withdrawn,
    regulars, biggest, weekdays, count: expenses.length, uncategorised: all.filter((t) => !t.mainCategoryID).length,
    small: { count: small.length, total: sum(small) }, generatedAt: data.generatedAt,
  };
}

// ---------------------------------------------------------------------------
// Building blocks. Text only ever goes in as text (INV-35).
// ---------------------------------------------------------------------------

function el(tag, cls, ...children) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.append(...children.filter((c) => c != null));
  return n;
}

const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...children) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  n.append(...children);
  return n;
}
const use = (id, cls) => svg("svg", { class: cls, "aria-hidden": "true" }, svg("use", { href: `#${id}` }));
const strong = (text) => el("strong", "num", text);

// A category never appears without its glyph: the app's icon as a tinted mask,
// or a plain dot for the few things that have none.
function glyph(cat) {
  const n = el("span", cat.icon ? "glyph" : cat.color ? "dot" : "dot kept");
  n.style.background = cat.color;
  if (cat.icon) {
    const url = `url("data:image/png;base64,${cat.icon}")`;
    n.style.webkitMaskImage = url;
    n.style.maskImage = url;
  }
  return n;
}
const tag = (cat) => el("span", "tag", glyph(cat), cat.name);

const path = (cls, d) => svg("path", { class: cls, d });
const dot = (cls, cx, cy, r) => svg("circle", { class: cls, cx, cy, r });
const HEART = "c-20-12-17-28-8-28 5 0 8 4 8 7 0-3 3-7 8-7 9 0 12 16-8 28Z";
const smile = () => [path("mouth", "M99 128c14 5 28 5 42 0 0 38-42 38-42 0Z"), path("tongue", "M107 149c8-8 18-8 26 0-6 9-20 9-26 0Z")];
const happy = () => path("face", "M74 112c5-15 23-15 28 0M138 112c5-15 23-15 28 0");

// Each look is a face, plus props drawn around the card. Coordinates are the
// card's own 240 by 190 box; props may stick out of it.
const LOOKS = {
  happy: () => ({ face: [happy(), ...smile()] }),
  wow: () => ({
    face: [path("face", "M88 100v10M152 100v10"), path("mouth", "M120 124c18 0 18 34 0 34s-18-34 0-34Z"),
      path("tongue", "M111 149c5-5 13-5 18 0-4 10-14 10-18 0Z")],
  }),
  traveller: () => ({
    face: [happy(), ...smile()],
    behind: [path("leg one", "M88 168v32h-13"), path("leg two", "M150 168v32h-13")],
  }),
  detective: () => ({
    face: [dot("white", 86, 106, 17), dot("white", 152, 106, 17), dot("mouth", 79, 100, 8), dot("mouth", 145, 100, 8),
      path("face", "M106 142c8 6 18 6 26-2")],
    front: [svg("g", { class: "lens" }, path("handle", "M10 44l30 42"), dot("glass", -14, 8, 40),
      path("glint", "M-38 4c2-12 10-20 22-22"), dot("c-body", 42, 88, 15))],
  }),
  baby: () => ({
    face: [dot("mouth", 86, 108, 12), dot("mouth", 154, 108, 12), dot("white", 82, 103, 4), dot("white", 150, 103, 4),
      path("lash", "M72 100l-9-6M76 94l-6-9M168 100l9-6M164 94l6-9"), dot("cheek", 62, 130, 11), dot("cheek", 178, 130, 11),
      path("face", "M106 132c8 10 20 10 28 0")],
    front: [path("bow", "M120 24C98-6 72 0 78 24s22 24 42 0ZM120 24c22-30 48-24 42 0s-22 24-42 0Z"), dot("bow-knot", 120, 24, 10)],
  }),
  cool: () => ({
    face: [path("shades", "M62 94h50c2 26-6 36-24 36S62 120 62 94ZM128 94h50c0 26-8 36-26 36s-26-10-24-36Z"),
      path("face", "M58 95h124"), path("glint", "M74 104l8 12M140 104l8 12"), path("face", "M104 146c12 8 26 6 34-6")],
  }),
  inlove: () => ({ face: [path("heart", `M88 124${HEART}`), path("heart", `M152 124${HEART}`), ...smile()] }),
  coffee: () => ({
    face: [happy(), path("face", "M108 136c7 8 17 8 24 0")],
    front: [svg("g", { class: "mug" }, path("steam", "M-22 78c-8-10 8-16 0-28M2 78c-8-10 8-16 0-28"),
      path("mug-ear", "M-34 104c-22-4-22 28 0 24"), path("mug-cup", "M-36 92h52v32c0 14-8 22-20 22h-12c-12 0-20-8-20-22Z"),
      path("mug-top", "M-30 98h40"), dot("c-body", 20, 122, 14))],
  }),
};

function card(look, tone = "") {
  const { face, behind = [], front = [] } = LOOKS[look]();
  return svg("svg", { class: `buddy ${look} ${tone}`, viewBox: "0 0 240 190", "aria-hidden": "true" },
    svg("g", { transform: "rotate(-6 120 100)" },
      ...behind, svg("use", { href: "#card" }), svg("g", { transform: "translate(0 -10)" }, ...face), ...front));
}

function slide(sky, avatar, title, ...content) {
  const s = el("section", `slide sky-${sky}`);
  s.setAttribute("aria-roledescription", "slide");
  s.append(el("h2", "", title), ...content.filter(Boolean),
    el("div", "cloudy", use("spark", "spark"), use("spark", "spark two"), ...[avatar].flat(), use("puffs", "puffs")));
  return s;
}

// The card hops from the first month to the last while the cover is up.
function journey(months) {
  const strip = el("div", "months", ...months.map((m) => el("div", "month", el("b", "", monthName(m, "short").slice(0, 3)), el("i"))));
  strip.style.setProperty("--n", months.length);
  const rider = card("traveller");
  rider.style.setProperty("--n", months.length);
  strip.setAttribute("aria-hidden", "true");
  return [strip, rider];
}

const lead = (...parts) => el("p", "lead", ...parts);

function sized(cls, prop, ratio, color) {
  const b = el("b", cls);
  b.style[prop] = `${Math.max(ratio * 100, 1.5)}%`;
  if (color) b.style.background = color;
  return b;
}

function columns(items) {
  const max = Math.max(...items.map((i) => i.value));
  const wrap = el("div", "viz cols");
  wrap.setAttribute("role", "img");
  wrap.setAttribute("aria-label", items.map((i) => `${i.label} ${i.text}`).join(", "));
  for (const i of items) {
    const bar = el("b");
    bar.style.flex = `0 1 ${(i.value / max) * 82}%`;
    wrap.append(el("div", i.hot ? "hot" : "", el("span", "num", i.text), bar, el("span", "", i.label)));
  }
  return wrap;
}

function rows(items) {
  return el("ol", "viz card", ...items.map((i) =>
    el("li", "row", el("span", "n", i.name), el("span", "num", i.value), i.note && el("small", "", ...i.note), i.meter)));
}

// One hundred cells share the income out; largest remainders get the leftovers.
function rectangle(a) {
  const top = a.categories.slice(0, 5);
  const parts = top.map((c) => ({ name: c.name, color: c.color, icon: c.icon, total: c.total }));
  const rest = a.spent - sum(top.map((c) => ({ amount: c.total })));
  if (rest > 0) parts.push({ name: "Everything else", color: "#a4a7ae", total: rest });
  if (a.income > a.spent) parts.push({ name: "Not spent", color: "", total: a.income - a.spent });
  const whole = parts.reduce((s, p) => s + p.total, 0);
  for (const p of parts) {
    p.exact = (p.total / whole) * 100;
    p.cells = Math.floor(p.exact);
  }
  const missing = 100 - parts.reduce((s, p) => s + p.cells, 0);
  [...parts].sort((x, y) => y.exact % 1 - x.exact % 1).slice(0, missing).forEach((p) => p.cells++);

  const grid = el("div", "grid");
  grid.setAttribute("aria-hidden", "true");
  for (const p of parts) {
    for (let i = 0; i < p.cells; i++) {
      const cell = el("i");
      cell.style.background = p.color;
      cell.style.setProperty("--i", grid.childElementCount);
      grid.append(cell);
    }
  }
  const legend = el("ul", "legend", ...parts.map((p) =>
    el("li", "", glyph(p), el("span", "n", p.name), el("span", "num", money(p.total)))));
  return el("div", "viz", legend, grid);
}

// Largest scale at which every circle fits: try spots touching two walls or
// neighbours, biggest circle first, and shrink until a full set works.
function pack(w, h, radii, gap = 6) {
  const place = (r) => {
    const done = [];
    let budget = 400;
    const spots = (ri) => {
      const xs = [ri, w - ri], ys = [ri, h - ri];
      const out = xs.flatMap((x) => ys.map((y) => [x, y]));
      const rings = done.map(([x, y, rj]) => [x, y, rj + ri + gap]);
      rings.forEach(([cx, cy, d], i) => {
        for (const x of xs) {
          const s = d * d - (x - cx) ** 2;
          if (s >= 0) out.push([x, cy + Math.sqrt(s)], [x, cy - Math.sqrt(s)]);
        }
        for (const y of ys) {
          const s = d * d - (y - cy) ** 2;
          if (s >= 0) out.push([cx + Math.sqrt(s), y], [cx - Math.sqrt(s), y]);
        }
        for (const [ox, oy, e] of rings.slice(i + 1)) {
          const D = Math.hypot(ox - cx, oy - cy), along = (d * d - e * e + D * D) / (2 * D), s = d * d - along * along;
          if (s < 0) continue;
          const ux = (ox - cx) / D, uy = (oy - cy) / D, off = Math.sqrt(s);
          out.push([cx + ux * along - uy * off, cy + uy * along + ux * off], [cx + ux * along + uy * off, cy + uy * along - ux * off]);
        }
      });
      return out.filter(([x, y]) => x >= ri - 0.01 && y >= ri - 0.01 && x <= w - ri + 0.01 && y <= h - ri + 0.01
        && rings.every(([cx, cy, d]) => Math.hypot(x - cx, y - cy) >= d - 0.01))
        .sort((a, b) => a[1] - b[1]); // highest free spot first, away from the card below
    };
    const next = (i) => {
      if (i === r.length) return true;
      for (const [x, y] of i ? spots(r[i]) : [[r[0], r[0]]]) {
        if (--budget < 0) return false;
        done.push([x, y, r[i]]);
        if (next(i + 1)) return true;
        done.pop();
      }
      return false;
    };
    return next(0) ? done : null;
  };
  for (let scale = Math.min(w, h) / 2 / radii[0]; scale * radii[0] > 4; scale *= 0.97) {
    const found = place(radii.map((r) => r * scale));
    if (found) return found;
  }
  return null;
}

// Area, not width, follows the amount.
function bubbles(items) {
  const list = el("ol", "viz bubbles", ...items.map((t) => {
    const b = el("li", "", glyph(t.category), el("span", "n", t.name), el("strong", "num", money(t.amount)), el("small", "", t.when));
    b.style.setProperty("--tint", t.category.color);
    return b;
  }));
  new ResizeObserver(() => {
    const spots = pack(list.clientWidth, list.clientHeight, items.map((t) => Math.sqrt(t.amount)));
    spots?.forEach(([x, y, r], i) => {
      const b = list.children[i];
      b.style.left = `${x - r}px`;
      b.style.top = `${y - r}px`;
      b.style.setProperty("--d", `${2 * r}px`);
      b.classList.toggle("tiny", r < 50);
    });
  }).observe(list);
  return list;
}

function compare(label, part, whole) {
  return el("div", "", `${label}: ${percent(part, whole)}`, el("div", "track", sized("", "width", part / whole)));
}

// ---------------------------------------------------------------------------
// The story
// ---------------------------------------------------------------------------

function buildSlides(a) {
  const span = `${monthName(a.months[0])} to ${monthName(a.months.at(-1))}`;
  const topThree = a.categories.slice(0, 3);
  const topShare = percent(topThree.reduce((s, c) => s + c.total, 0), a.spent);
  const oddName = monthName(a.months[a.odd]);
  const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const LONG = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
  const busiest = a.weekdays.indexOf(Math.max(...a.weekdays));

  const cover = slide("blue", journey(a.months), "Where our money went", lead(`${span} ${YEAR}`));
  cover.classList.add("cover", "trip");

  const flow = slide("lilac", card("detective"), `${money(a.income)} in, ${money(a.spent)} out`,
    lead("On balance, ", strong(money(Math.abs(a.saved))), a.saved >= 0 ? " moved into savings." : " came out of savings."),
    rectangle(a));
  flow.classList.add("inspect");

  const where = slide("blue", card("baby", "pink"), `${topShare} went to three things`,
    a.topSub && lead(tag(a.topSub), " alone was ", strong(money(a.topSub.total)), "."),
    rows(a.categories.slice(0, 5).map((c) => ({
      name: tag(c), value: money(c.total),
      meter: el("div", "meter", sized("", "width", c.total / a.categories[0].total, c.color)),
    }))));

  const oddLead = lead("A typical month cost ", strong(money(a.typical)), `. ${oddName} cost `, strong(money(a.perMonth[a.odd])), ".");
  if (a.cause) oddLead.append(" The main reason: ", tag(a.cause), ", ", strong(money(a.cause.total)), ".");
  if (a.cause && Math.abs(a.withdrawn - a.cause.total) < 1) oddLead.append(" The same amount came out of savings.");
  const odd = slide("peach", card("cool"), `${oddName} was the odd one out`, oddLead,
    columns(a.months.map((m, i) => ({
      label: monthName(m, "short").slice(0, 3), value: a.perMonth[i],
      text: (a.perMonth[i] / 1000).toLocaleString("nl-BE", { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + "k",
      hot: i === a.odd,
    }))));

  const small = slide("sun", card("wow"), "The small stuff added up",
    lead(strong(String(a.small.count)), ` payments under ${money(SMALL)} came to`),
    el("p", "viz huge", money(a.small.total)),
    el("div", "viz compare",
      compare("Share of all payments", a.small.count, a.count),
      compare("Share of the money", a.small.total, a.spent)));

  const regulars = slide("red", card("inlove"), "We kept coming back",
    lead("The names that showed up most often."),
    rows(a.regulars.map((p) => ({ name: p.name, value: `${p.visits}×`, note: [tag(p.category), `, ${money(p.total)} in total`] }))));
  regulars.classList.add("dense");

  const biggest = slide("lilac", card("wow"), "The big ones",
    lead("Bigger bubble, bigger bill. Regular bills left out."),
    bubbles(a.biggest.map((t) => ({ ...t, when: `${+t.date.slice(8)} ${monthName(t.date.slice(0, 7), "short")}` }))));

  const week = slide("blue", card("coffee"), `${LONG[busiest]} is spending day`,
    lead(strong(String(a.weekdays[busiest])), ` of our ${a.count} payments happened on a ${LONG[busiest]}.`),
    columns(a.weekdays.map((n, i) => ({ label: DAYS[i], value: n, text: String(n), hot: i === busiest }))));

  const replay = el("button", "pill", "Watch again");
  replay.type = "button";
  replay.addEventListener("click", () => go(0));
  const home = el("a", "pill light", "Open the budget");
  home.href = "../";
  const stamp = a.generatedAt
    ? new Date(a.generatedAt).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" }) : null;
  const end = slide("blue", [card("happy"), card("happy", "lilac"), card("baby", "pink")], `That was ${YEAR}`,
    lead("On to the next one."),
    el("div", "actions", replay, home),
    stamp && el("p", "note", `Data from ${stamp}${a.uncategorised ? `, ${a.uncategorised} payments still unlabelled` : ""}.`));
  end.classList.add("cover", "family");

  return [cover, flow, where, odd, small, regulars, biggest, week, end];
}

// ---------------------------------------------------------------------------
// Player: tap right or left, swipe, hold to pause, arrows and space.
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);
let slides = [];
let fills = [];
let current = 0;
let elapsed = 0;
let last = 0;
let paused = false;
let held = false;

function go(i) {
  current = Math.min(Math.max(i, 0), slides.length - 1);
  elapsed = 0;
  slides.forEach((s, n) => {
    s.classList.toggle("on", n === current);
    s.inert = n !== current;
  });
  paint();
}

function paint() {
  fills.forEach((f, n) => {
    const done = n < current ? 1 : n > current ? 0 : current === slides.length - 1 ? 1 : elapsed / SLIDE_MS;
    f.style.transform = `scaleX(${done})`;
  });
}

function setHeld(on) {
  held = on;
  $("story").classList.toggle("still", paused || held);
}

function setPaused(on) {
  paused = on;
  setHeld(held);
  $("story").classList.toggle("paused", on);
  $("pause").setAttribute("aria-label", on ? "Play" : "Pause");
}

function tick(now) {
  const step = Math.min(now - last, 100);
  last = now;
  if (!paused && !held && current < slides.length - 1) {
    elapsed += step;
    if (elapsed >= SLIDE_MS) go(current + 1);
    else paint();
  }
  requestAnimationFrame(tick);
}

function wirePlayer() {
  const story = $("story");
  let start = null;
  story.addEventListener("pointerdown", (e) => {
    if (e.target.closest("a, button")) return;
    start = { x: e.clientX, y: e.clientY, at: performance.now() };
    setHeld(true);
  });
  window.addEventListener("pointerup", (e) => {
    setHeld(false);
    if (!start) return;
    const dx = e.clientX - start.x;
    const dy = e.clientY - start.y;
    const quick = performance.now() - start.at < 300;
    start = null;
    if (Math.abs(dx) > 40 && Math.abs(dx) > Math.abs(dy)) return go(current + (dx < 0 ? 1 : -1));
    if (!quick || Math.hypot(dx, dy) > 12) return;
    const box = story.getBoundingClientRect();
    go(current + (e.clientX - box.left < box.width * 0.3 ? -1 : 1));
  });
  window.addEventListener("pointercancel", () => { setHeld(false); start = null; });
  story.addEventListener("contextmenu", (e) => e.preventDefault());
  $("pause").addEventListener("click", () => setPaused(!paused));
  $("prev").addEventListener("click", () => go(current - 1));
  $("next").addEventListener("click", () => go(current + 1));
  window.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight") go(current + 1);
    else if (e.key === "ArrowLeft") go(current - 1);
    else if (e.key === " " && !e.target.closest("a, button")) { e.preventDefault(); setPaused(!paused); }
  });
}

function startStory(data) {
  slides = buildSlides(analyse(data));
  $("slides").replaceChildren(...slides);
  fills = slides.map(() => el("b"));
  $("bars").replaceChildren(...fills.map((f) => el("i", "", f)));
  $("lock").hidden = true;
  $("story").hidden = false;
  wirePlayer();
  setPaused(matchMedia("(prefers-reduced-motion: reduce)").matches);
  go(0);
  last = performance.now();
  requestAnimationFrame(tick);
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

async function unlock(passphrase, remember) {
  const res = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Could not load the data (${res.status}).`);
  const data = await decryptEnvelope(await res.json(), passphrase);
  if (remember) localStorage.setItem(STORAGE_KEY, passphrase);
  startStory(applyNames(data, await loadNames(data.categories).catch(() => [])));
}

const explain = (err) => (err.name === "OperationError" ? "That passphrase doesn't work." : err.message);

function showLock(message) {
  $("lock").hidden = false;
  $("lock-error").textContent = message ?? "";
  $("lock-error").hidden = !message;
}

function boot() {
  $("lock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const button = e.target.querySelector("button");
    button.disabled = true;
    try {
      await unlock($("passphrase").value, $("remember").checked);
    } catch (err) {
      showLock(explain(err));
    } finally {
      button.disabled = false;
    }
  });
  const stored = localStorage.getItem(STORAGE_KEY);
  if (stored) unlock(stored, false).catch((err) => showLock(explain(err)));
  else showLock();
}

boot();
