"""Static style and script of the HTML report. Neither ever receives data."""

# Severity marks use a fixed status palette; text always uses the text colors.
STYLE = """
:root {
  color-scheme: light dark;
  --page: #f9f9f9;
  --surface: #ffffff;
  --text: #191919;
  --text-soft: #666666;
  --line: #e7e7e7;
  --link: #1b64be;
  --good: #0aac23;
  --warning: #fbb315;
  --serious: #f18a59;
  --critical: #dc3c3d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #0b0b0b;
    --surface: #191919;
    --text: #efefef;
    --text-soft: #9c9c9c;
    --line: #303030;
    --link: #6aabf1;
  }
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body {
  margin: 0;
  background: var(--page);
  color: var(--text);
  font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
}
main { max-width: 1280px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 22px; margin: 0 0 8px; }
h2 { font-size: 17px; margin: 32px 0 8px; }
h3 { font-size: 14px; margin: 16px 0 8px; }
p { margin: 4px 0; }
a { color: var(--link); }
.soft, .sub { color: var(--text-soft); }
.sub { display: block; font-size: 12px; }
.attention, .warn {
  background: var(--surface);
  border: 1px solid var(--line);
  border-left: 6px solid var(--critical);
  border-radius: 4px;
  padding: 8px 12px;
}
.attention { margin-top: 24px; }
.attention.calm { border-left-color: var(--good); }
.attention h2 { margin-top: 0; }
.warn { border-left-color: var(--warning); }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 8px; }
.tile {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 4px;
  padding: 8px 12px;
}
.tile .value { display: block; font-size: 28px; font-weight: 600; line-height: 1.3; }
.dot {
  display: inline-block;
  width: 10px;
  height: 10px;
  margin-right: 6px;
  border-radius: 50%;
}
.sev-critical { background: var(--critical); }
.sev-high { background: var(--serious); }
.sev-medium { background: var(--warning); }
.sev-low { background: var(--text-soft); }
.sev-unknown { border: 2px solid var(--text-soft); }
.status { white-space: nowrap; }
.icon {
  display: inline-block;
  width: 18px;
  height: 18px;
  margin-right: 4px;
  border: 2px solid;
  border-radius: 50%;
  font-size: 11px;
  font-weight: 700;
  line-height: 14px;
  text-align: center;
}
.status-ok .icon { border-color: var(--good); }
.status-partial .icon { border-color: var(--warning); }
.status-no_coverage .icon { border-color: var(--serious); }
.status-failed .icon { border-color: var(--critical); }
.status-failed, .status-partial, .status-no_coverage { font-weight: 600; }
.scroll { overflow-x: auto; background: var(--surface); border: 1px solid var(--line); }
table { width: 100%; border-collapse: collapse; }
th, td {
  padding: 6px 8px;
  border-bottom: 1px solid var(--line);
  text-align: left;
  vertical-align: top;
}
th { font-weight: 600; }
td { overflow-wrap: break-word; min-width: 64px; }
td.long { min-width: 220px; overflow-wrap: anywhere; }
td.number { font-variant-numeric: tabular-nums; }
td.keep { white-space: nowrap; }
tr.group th { background: var(--page); font-size: 15px; padding-top: 12px; }
.filters { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; margin: 8px 0; }
.filters label { display: flex; flex-direction: column; gap: 2px; }
.filters label.check { flex-direction: row; align-items: center; gap: 6px; padding-bottom: 4px; }
select { font: inherit; max-width: 100%; }
"""

SCRIPT = """
(() => {
  "use strict";
  const filters = document.querySelector(".filters");
  if (!filters) return;
  const byId = (id) => document.getElementById(id);
  const severity = byId("f-severity");
  const repository = byId("f-repo");
  const environment = byId("f-env");
  const onlyNew = byId("f-new");
  const note = byId("f-note");
  const count = byId("f-count");
  const groups = Array.from(document.querySelectorAll("#findings tbody"));
  const apply = () => {
    let shown = 0;
    let total = 0;
    for (const group of groups) {
      const rows = group.querySelectorAll("tr[data-severity]");
      const excluded = environment.value !== "" && group.dataset.env !== environment.value;
      let visible = 0;
      for (const row of rows) {
        const match = !excluded
          && (severity.value === "" || row.dataset.severity === severity.value)
          && (repository.value === "" || row.dataset.repo === repository.value)
          && (!onlyNew.checked || row.dataset.state === "new");
        row.hidden = !match;
        if (match) visible += 1;
      }
      group.hidden = excluded;
      group.querySelector("tr.empty").hidden = visible > 0;
      group.querySelector(".group-count").textContent = visible + " de " + rows.length;
      shown += visible;
      total += rows.length;
    }
    const message = repository.selectedOptions[0].dataset.note || "";
    note.textContent = message;
    note.hidden = message === "";
    count.textContent = "Mostrando " + shown + " de " + total + " hallazgos listados.";
  };
  filters.addEventListener("input", apply);
  filters.addEventListener("change", apply);
  filters.hidden = false;
  apply();
})();
"""
