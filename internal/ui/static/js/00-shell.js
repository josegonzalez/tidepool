// The page shell: the theme switch, the slide-in menu and the account
// menu. The server concatenates every js/*.js file in name order into
// one bundle (static.go) for every page; what only some pages use is in
// static/pages/. The bundle loads before Alpine so the alpine:init
// listeners are attached when Alpine starts. Templates use Alpine's CSP
// build, so expressions in them stay simple: property reads, method
// calls and comparisons. Anything more lives here.

const themes = ["auto", "light", "dark"];
const themeNames = { auto: "Auto", light: "Light", dark: "Dark" };

// The theme cookie the server reads to render <html data-theme>, so the
// page never flashes the wrong theme. "auto" follows the system.
const themeCookie = "tidepool_theme";

function saveTheme(theme) {
  let cookie = themeCookie + "=" + theme + "; Path=/; Max-Age=31536000; SameSite=Lax";
  if (location.protocol === "https:") {
    cookie += "; Secure";
  }
  document.cookie = cookie;
}

function applyTheme(theme) {
  if (theme === "auto") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", theme);
  }
}

document.addEventListener("alpine:init", () => {
  Alpine.data("shell", () => ({
    theme: "auto",
    menuOpen: false,
    accountOpen: false,

    init() {
      const current = document.documentElement.getAttribute("data-theme");
      this.theme = themes.includes(current) ? current : "auto";
      // The slide-in menu only exists on narrow screens (03-menu.css);
      // widening the window past it closes the menu.
      const wide = window.matchMedia("(width > 900px)");
      wide.addEventListener("change", (event) => {
        if (event.matches) {
          this.menuOpen = false;
        }
      });
    },

    get themeLabel() {
      return "Theme: " + themeNames[this.theme] + ". Change theme";
    },

    isTheme(theme) {
      return this.theme === theme;
    },

    setTheme(theme) {
      if (!themes.includes(theme)) {
        return;
      }
      this.theme = theme;
      applyTheme(theme);
      saveTheme(theme);
    },

    cycleTheme() {
      this.setTheme(themes[(themes.indexOf(this.theme) + 1) % themes.length]);
    },

    toggleMenu() {
      if (this.menuOpen) {
        this.closeMenu();
      } else {
        this.openMenu();
      }
    },

    openMenu() {
      this.menuOpen = true;
      this.$nextTick(() => {
        const first = this.$refs.drawer.querySelector("a, button");
        if (first) {
          first.focus();
        }
      });
    },

    closeMenu() {
      if (!this.menuOpen) {
        return;
      }
      this.menuOpen = false;
      this.$refs.menuButton.focus();
    },

    // Closes the menu when focus moves out of it to anything but the menu
    // button (which toggles it), such as by tabbing past its last item.
    closeIfFocusLeft(event) {
      const next = event.relatedTarget;
      if (next === null || this.$refs.drawer.contains(next) || next === this.$refs.menuButton) {
        return;
      }
      this.menuOpen = false;
    },

    toggleAccount() {
      this.accountOpen = !this.accountOpen;
    },

    closeAccount() {
      this.accountOpen = false;
    },

    // Escape closes both menus. When focus was in the account menu, it goes
    // back to the account button rather than being lost with the menu.
    closeAll() {
      if (this.accountOpen && this.$refs.accountMenu.contains(document.activeElement)) {
        this.$refs.accountButton.focus();
      }
      this.closeAccount();
      this.closeMenu();
    },
  }));
});

// Signing out ends the session's event streams on the server. Close the
// page's own first, so the browser doesn't see them drop and the SSE
// extension doesn't log an error as the page leaves. The extension closes
// an element's stream when htmx cleans the element up.
document.addEventListener("submit", (event) => {
  if (!event.target.matches('form[action="/logout"]') || typeof htmx === "undefined") {
    return;
  }
  for (const el of document.querySelectorAll("[sse-connect]")) {
    htmx.trigger(el, "htmx:beforeCleanupElement");
  }
});
