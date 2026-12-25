// The servers list (templates/pages/servers.html), which reloads itself
// when a server changes.

// A reload of the list asks for as many rows as are shown, so the rows
// "Load more" added stay.
document.addEventListener("htmx:configRequest", (event) => {
  if (!event.detail.elt.matches("[data-reload-rows]")) {
    return;
  }
  const rows = document.querySelectorAll("#vms-rows > tr:not(.rows-more)").length;
  if (rows > 0) {
    event.detail.parameters.shown = String(rows);
  }
});
