// Search over every program with a page, from search-index.js (aggregate::SearchEntry): the nav's
// box on every page lists the best matches as one types, and the search page shows them all. Text
// from the index is set as text, never as markup. The index is a script rather than JSON so that
// it loads from a site opened from disk too, where browsers refuse fetch. All of it is scoped to
// this function, as other scripts on the page share the global scope.
(() => {
const script = document.currentScript;
const root = script.dataset.root;
// The cluster's explorer page for an address: its URL holds {address} where the address goes.
const explorer = (address) => script.dataset.explorer.replace("{address}", address);
const SUGGESTIONS = 8;
const RESULTS = 500;

// The index, loaded once by a script that calls pqreadySearchIndex with it. A failed load is
// forgotten, so the next search tries again.
let index = null;
function load() {
  index ??= new Promise((resolve, reject) => {
    window.pqreadySearchIndex = resolve;
    const loader = document.createElement("script");
    loader.src = root + "search-index.js";
    loader.onerror = () => {
      index = null;
      loader.remove();
      reject(new Error("could not load " + loader.src));
    };
    document.head.append(loader);
  });
  return index;
}

// How well entry `e` matches `query`: lower is better, null for no match. `exact`: the query as
// typed, as IDs and addresses are case-sensitive.
function rank(e, query, exact) {
  const [id, name, authority] = e;
  const lower = name.toLowerCase();
  const tests = [
    id === exact,
    lower === query,
    authority === exact,
    lower.startsWith(query),
    id.startsWith(exact),
    lower.includes(query),
    id.toLowerCase().includes(query),
    authority.toLowerCase().includes(query),
  ];
  const at = tests.indexOf(true);
  return at < 0 ? null : at;
}

// The entries matching `text`, best first: named and scanned programs before others alike.
async function search(text) {
  const exact = text.trim();
  const query = exact.toLowerCase();
  if (query === "") return [];
  const entries = await load();
  return entries
    .map((e) => [rank(e, query, exact), e])
    .filter(([r]) => r !== null)
    .sort(([ra, a], [rb, b]) => ra - rb || b[7] - a[7] || (a[1] === "") - (b[1] === "") || a[1].localeCompare(b[1]) || a[0].localeCompare(b[0]))
    .map(([, e]) => e);
}

function page(id) {
  return root + "programs/" + id + ".html";
}

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

// The nav's box: suggestions under it, chosen with the arrow keys and Enter, or by pointer.
const form = document.querySelector("form.site-search");
const box = form.elements.q;
const list = form.querySelector(".quick");
let active = -1;

function setActive(i) {
  const items = [...list.querySelectorAll("[role=option]")];
  active = Math.max(-1, Math.min(i, items.length - 1));
  items.forEach((item, j) => item.setAttribute("aria-selected", String(j === active)));
  if (active >= 0) box.setAttribute("aria-activedescendant", items[active].id);
  else box.removeAttribute("aria-activedescendant");
}

function close() {
  list.hidden = true;
  box.setAttribute("aria-expanded", "false");
  setActive(-1);
}

async function suggest() {
  const text = box.value;
  let found;
  try {
    found = await search(text);
  } catch {
    return close();
  }
  if (box.value !== text) return;
  list.replaceChildren(
    ...found.slice(0, SUGGESTIONS).map((e, i) => {
      const [id, name, , , vulnerable, , invokedBy, scanned] = e;
      const notes = [scanned ? (vulnerable.length ? "vulnerable" : "") : "not scanned", invokedBy ? `invoked by ${invokedBy.toLocaleString("en")}` : ""].filter(Boolean);
      const link = el("a", { href: page(id) }, el("span", { className: "quick-name", textContent: name || id }), el("span", { className: "id", textContent: (name ? id + " " : "") + notes.map((n) => "· " + n).join(" ") }));
      return el("li", { id: "site-search-" + i, role: "option" }, link);
    }),
  );
  if (found.length > 0) {
    const count = found.length === 1 ? "The 1 result" : `All ${found.length.toLocaleString("en")} results`;
    const all = el("a", { href: root + "search.html?q=" + encodeURIComponent(text.trim()), textContent: count });
    list.append(el("li", { className: "quick-all" }, all));
  }
  list.hidden = text.trim() === "";
  box.setAttribute("aria-expanded", String(!list.hidden));
  setActive(-1);
}

box.addEventListener("focus", () => load().catch(() => {}), { once: true });
box.addEventListener("input", suggest);
box.addEventListener("keydown", (e) => {
  if (list.hidden) return;
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    setActive(active + (e.key === "ArrowDown" ? 1 : -1));
  } else if (e.key === "Enter" && active >= 0) {
    e.preventDefault();
    location.href = list.querySelectorAll("[role=option] a")[active].href;
  } else if (e.key === "Escape") {
    close();
  }
});
document.addEventListener("click", (e) => {
  if (!form.contains(e.target)) close();
});

// The search page: every match, as the programs table shows them.
const results = document.getElementById("search-results");
if (results) {
  const pageForm = document.getElementById("search");
  const status = document.getElementById("search-status");
  const AUTHORITY = { key: "Key", pda: "PDA" };

  function badges(pairs, kind) {
    if (pairs.length === 0) return [el("span", { className: "muted", textContent: "—" })];
    return pairs.map(([label, confidence]) => el("span", { className: `ev ev-${kind}` + (confidence === "review" ? " review" : ""), textContent: label + (confidence === "review" ? " (review)" : "") }));
  }

  function row(e) {
    const [id, name, authority, kind, vulnerable, pq, invokedBy, scanned] = e;
    const program = name
      ? [el("a", { href: page(id), textContent: name }), el("div", { className: "id" }, el("code", { textContent: id }))]
      : [el("a", { className: "addr", href: page(id) }, el("code", { textContent: id }))];
    let who;
    if (!scanned) who = [el("span", { className: "muted", textContent: "Not scanned" })];
    else if (AUTHORITY[kind]) who = [AUTHORITY[kind], el("div", { className: "id" }, el("a", { className: "addr", href: explorer(authority) }, el("code", { textContent: authority })))];
    else if (kind === "immutable") who = [el("strong", { className: "warn", textContent: "Immutable" })];
    else who = [el("span", { className: "muted", textContent: "Not profiled" })];
    const callers = invokedBy === null ? el("span", { className: "muted", textContent: "—" }) : invokedBy > 0 ? el("a", { href: page(id) + "#invoked-by", textContent: invokedBy.toLocaleString("en") }) : "0";
    return el("tr", {}, el("td", {}, ...program), el("td", {}, ...badges(vulnerable, "v")), el("td", {}, ...badges(pq, "pq")), el("td", {}, ...who), el("td", { className: "num" }, callers));
  }

  async function show() {
    const text = pageForm.elements.q.value;
    let found;
    try {
      found = await search(text);
    } catch {
      status.textContent = "The index of programs could not be loaded. Reload the page to try again.";
      return;
    }
    if (pageForm.elements.q.value !== text) return;
    results.tBodies[0].replaceChildren(...found.slice(0, RESULTS).map(row));
    results.hidden = found.length === 0;
    const q = text.trim();
    status.textContent = q === "" ? "Type a name, program ID or upgrade authority." : found.length === 0 ? `Nothing matches “${q}”.` : `${found.length.toLocaleString("en")} match “${q}”` + (found.length > RESULTS ? ` · showing the first ${RESULTS}` : "");
    // Keep the query in the address, where the browser allows it: not on a page opened from disk.
    try {
      history.replaceState(null, "", q === "" ? location.pathname : "?q=" + encodeURIComponent(q));
    } catch {}
  }

  pageForm.elements.q.value = new URLSearchParams(location.search).get("q") ?? "";
  pageForm.addEventListener("input", show);
  pageForm.addEventListener("submit", (e) => e.preventDefault());
  status.textContent = "Loading the index…";
  show();
}
})();
