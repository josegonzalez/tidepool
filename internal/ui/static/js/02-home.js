// The home page's server cards (templates/partials/servers.html), which
// reload themselves when a server changes.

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
