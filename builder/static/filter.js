// Filters a table in place: the search box against each row's data-search, and each select against
// the row's data attribute of the same name. Without JavaScript the form stays hidden and every row
// shows.
const form = document.getElementById("filter");
const rows = [...document.querySelectorAll("table.filtered tbody tr")];
const shown = document.getElementById("shown");
const selects = [...form.querySelectorAll("select")];

// `values`: a row's values for one select, space-separated, empty when it has none.  `want`: "any",
// a value, or "" for none.
function matches(values, want) {
  if (want === "any") return true;
  if (want === "") return values === "";
  return values.split(" ").includes(want);
}

function apply() {
  const query = form.q.value.trim().toLowerCase();
  let n = 0;
  for (const row of rows) {
    const show =
      (query === "" || row.dataset.search.includes(query)) &&
      selects.every((s) => matches(row.dataset[s.name], s.value));
    row.hidden = !show;
    n += show;
  }
  shown.textContent = n.toLocaleString("en");
}

form.addEventListener("input", apply);
form.addEventListener("submit", (e) => e.preventDefault());
form.q.value = new URLSearchParams(location.search).get("q") ?? "";
form.hidden = false;
apply();
