// Filters the programs table in place.
const form = document.getElementById("filter");
const rows = [...document.querySelectorAll("table.programs tbody tr")];
const shown = document.getElementById("shown");

function apply() {
  const query = form.q.value.trim().toLowerCase();
  const evidence = form.evidence.value;
  let n = 0;
  for (const row of rows) {
    const show =
      (query === "" || row.dataset.search.includes(query)) &&
      (evidence === "all" || row.dataset.kind.split(" ").includes(evidence));
    row.hidden = !show;
    n += show;
  }
  shown.textContent = n.toLocaleString("en");
}

form.addEventListener("input", apply);
form.addEventListener("submit", (e) => e.preventDefault());
form.hidden = false;
apply();
