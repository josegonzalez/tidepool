// The admin pages (templates/pages/admin-*.html).

document.addEventListener("alpine:init", () => {
  // The admin sidebar. On phones (09-admin.css) its links collapse
  // behind a menu button above the page, which opens and closes them;
  // on wider screens the button is hidden and the links always show.
  Alpine.data("adminNav", () => ({
    open: false,

    get navClass() {
      return this.open ? "open" : "";
    },

    toggle() {
      this.open = !this.open;
    },

    // Escape closes the links and returns focus to the button.
    close() {
      if (!this.open) {
        return;
      }
      this.open = false;
      this.$refs.toggle.focus();
    },
  }));

  // The form that makes a provider: the type chosen shows its picker, a
  // script or an OpenTofu module, and leaves the other out of the form.
  // Without scripts, both show and the server reads the type's.
  Alpine.data("providerForm", () => ({
    type: "script",

    init() {
      const checked = this.$el.querySelector('input[name="type"]:checked');
      this.type = checked ? checked.value : "script";
    },

    get isScript() {
      return this.type !== "opentofu";
    },

    get isModule() {
      return this.type === "opentofu";
    },

    pickType(event) {
      if (event.target.name === "type") {
        this.type = event.target.value;
      }
    },
  }));
});

// Forms that leave the page they are on (deleting a group or a
// permission set) ask first; the others use hx-confirm.
document.addEventListener("submit", (event) => {
  const message = event.target.dataset ? event.target.dataset.confirm : "";
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});
