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

// When a swap of a server's panel removes the control that had the
// focus, such as the button an action's new state leaves out, focus
// moves to the heading rather than fall to the page. The swap can be the
// action's answer or a live reload that comes first; either way htmx
// keeps the heading's focus through later swaps by its id. A form's
// answer with a message leaves the focus to it (02-account.js); a live
// reload that keeps a refusal's message doesn't, so it moves the focus
// too.
let focusInPanel = false;

document.addEventListener("htmx:beforeSwap", () => {
  const panel = document.getElementById("vm-panel");
  focusInPanel = Boolean(panel && panel.contains(document.activeElement));
});

document.addEventListener("htmx:afterSwap", (event) => {
  const was = focusInPanel;
  focusInPanel = false;
  const active = document.activeElement;
  if (!was || (active && active !== document.body)) {
    return;
  }
  const config = event.detail.requestConfig;
  const formAnswer = Boolean(config && config.elt && config.elt.closest("[data-swap-errors]"));
  if (formAnswer && document.querySelector("#vm-panel > .form-error")) {
    return;
  }
  const heading = document.getElementById("server-heading");
  if (heading) {
    heading.focus();
  }
});

// A reload of the home page's cards that is refused because the session
// ended keeps the cards shown, without htmx logging it as an error.
document.addEventListener("htmx:beforeSwap", (event) => {
  const detail = event.detail;
  if (detail.xhr.status === 401 && detail.requestConfig.elt.closest("#server-cards")) {
    detail.shouldSwap = false;
    detail.isError = false;
  }
});

// The home page says a card's refused action above the cards; focus
// starts on it so screen readers announce it and keyboard users start
// from it.
function focusHomeError() {
  const message = document.getElementById("home-error");
  if (message) {
    message.focus();
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", focusHomeError);
} else {
  focusHomeError();
}
