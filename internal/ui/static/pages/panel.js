// The forms htmx sends from the account, admin, servers and job pages
// (data-swap-errors): each page's cards sit in an element marked
// data-panel (#account-panel or #admin-panel), which htmx swaps after a
// form. Also the shown-once values and the token form those pages have.
// Pages link this before their own script.

document.addEventListener("alpine:init", () => {
  // A new API token's value and its Copy button.
  Alpine.data("copyValue", () => ({
    copied: false,

    // The value is shown once: take it off the page as the page is left,
    // so the back-forward cache can't show it again. One that isn't secret,
    // marked data-keep, stays.
    init() {
      if (this.$el.hasAttribute("data-keep")) {
        return;
      }
      window.addEventListener("pagehide", () => this.$el.remove(), { once: true });
    },

    get label() {
      return this.copied ? "Copied" : "Copy";
    },

    copy() {
      const value = this.$refs.value.textContent.trim();
      const done = () => {
        this.copied = true;
        setTimeout(() => {
          this.copied = false;
        }, 2000);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(value).then(done, () => this.select());
      } else {
        this.select();
      }
    },

    // Without the clipboard API (a plain-HTTP page), select the value so
    // it can be copied by hand.
    select() {
      const range = document.createRange();
      range.selectNodeContents(this.$refs.value);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    },
  }));

  // The token form: admin tokens can't be limited to servers, so the
  // servers field is off while the admin scope is picked.
  Alpine.data("tokenForm", () => ({
    scope: "",

    init() {
      const checked = this.$el.querySelector('input[name="scope"]:checked');
      this.scope = checked ? checked.value : "";
    },

    get adminScope() {
      return this.scope === "admin";
    },

    pickScope(event) {
      if (event.target.name === "scope") {
        this.scope = event.target.value;
      }
    },
  }));
});

// Answers to the account and admin forms (data-swap-errors). Any HTML answer is
// the page, with its notice or error, so it is swapped in whatever its
// status, where htmx would drop an error. A 401 means the session ended:
// sign in again and come back. Anything else (the middleware's JSON, a
// plain-text failure) isn't the page, so the panel stays and a message
// says what happened.
document.addEventListener("htmx:beforeSwap", (event) => {
  const detail = event.detail;
  if (!detail.requestConfig.elt.closest("[data-swap-errors]")) {
    return;
  }
  const xhr = detail.xhr;
  if ((xhr.getResponseHeader("Content-Type") || "").startsWith("text/html")) {
    detail.shouldSwap = true;
    detail.isError = false;
    return;
  }
  detail.shouldSwap = false;
  detail.isError = false;
  if (xhr.status === 401) {
    location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search));
    return;
  }
  showFormFailure(xhr.status);
});

// showFormFailure puts a message at the top of the page's panel for an
// answer that isn't the page.
function showFormFailure(status) {
  const panel = document.querySelector("[data-panel]");
  if (!panel) {
    return;
  }
  // The last answer's notice or error no longer applies.
  for (const old of panel.querySelectorAll(":scope > .notice, :scope > .form-error:not(.form-failure)")) {
    old.remove();
  }
  let message = panel.querySelector(".form-failure");
  if (!message) {
    message = document.createElement("p");
    message.className = "form-error form-failure";
    message.setAttribute("role", "alert");
    message.tabIndex = -1;
    panel.prepend(message);
  }
  message.textContent =
    status === 403
      ? "The server refused this (403). Reload the page and try again."
      : "Something went wrong (" + (status || "no answer") + "). Reload the page and try again.";
  message.focus();
}

// A request that never got an answer, such as when the server is down.
document.addEventListener("htmx:sendError", (event) => {
  if (event.detail.requestConfig.elt.closest("[data-swap-errors]")) {
    showFormFailure(0);
  }
});

// After a form's answer is swapped in, move focus to its notice or error
// so screen readers announce it and keyboard users start from it. A
// panel that reloads itself from a live stream keeps the focus where it
// was.
document.addEventListener("htmx:afterSettle", (event) => {
  if (!event.detail.elt.matches("[data-panel]") && !event.target.matches("[data-panel]")) {
    return;
  }
  const config = event.detail.requestConfig;
  if (!config || !config.elt || !config.elt.closest("[data-swap-errors]")) {
    return;
  }
  const message = document.querySelector("[data-panel] > .notice, [data-panel] > .form-error");
  if (message) {
    message.focus();
  }
});
