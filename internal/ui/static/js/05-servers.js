// The servers pages (templates/pages/servers.html, server.html): their
// panels reload themselves when a server changes.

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

// After a server's page reloads, its status region, which stays on the
// page, says the state and the progress log's last line when they
// changed, so screen readers announce them.
document.addEventListener("htmx:afterSettle", () => {
  const status = document.getElementById("vm-status");
  const announce = document.querySelector("#vm-panel [data-announce]");
  if (!status || !announce) {
    return;
  }
  const text = announce.textContent.trim();
  if (text !== status.dataset.said) {
    status.dataset.said = text;
    status.textContent = text;
  }
});
