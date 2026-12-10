// Filters the programs table in place.
const form = document.getElementById("filter");
const rows = [...document.querySelectorAll("table.programs tbody tr")];
const shown = document.getElementById("shown");

// `levels`: the levels of a row's badges on one side, space-separated, empty when it has
// none. `want`: "any", a level, or "" for none.
function matches(levels, want) {
  if (want === "any") return true;
  if (want === "") return levels === "";
  return levels.split(" ").includes(want);
}

function apply() {
  const query = form.q.value.trim().toLowerCase();
  const vulnerable = form.vulnerable.value;
  const pq = form.pq.value;
  let n = 0;
  for (const row of rows) {
    const show =
      (query === "" || row.dataset.search.includes(query)) &&
      matches(row.dataset.vulnerable, vulnerable) &&
      matches(row.dataset.pq, pq);
    row.hidden = !show;
    n += show;
  }
  shown.textContent = n.toLocaleString("en");
}

form.addEventListener("input", apply);
form.addEventListener("submit", (e) => e.preventDefault());
form.hidden = false;
apply();
