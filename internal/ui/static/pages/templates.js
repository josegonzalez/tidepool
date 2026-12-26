// The template editor and the host profile editor (templates/pages/
// template.html and host-profile.html). Each field is a
// .tf element with data-key and data-default; .tf-set marks a field the
// version sets, and the others inherit from the defaults. Editing
// a field sets it; its reset button makes it inherit again, which the
// form sends in the hidden "inherit" input. The unpublished changes are
// the fields whose value or inheritance differs from the current
// version's, which each field carries in data-published and
// data-published-set (the name in its data-published), so a page shown
// again after a failed save still counts the draft. Drafts live only in
// the page: leaving it with changes asks first. The hidden "fields" input
// lists the fields the page has: one that isn't in "inherit" is set.

// fieldValue is a field's value as text, as the server writes it: a
// checkbox is "true" or "false", and a group of checkboxes lists the
// checked values.
function fieldValue(el) {
  const boxes = el.querySelectorAll("input[type=checkbox]");
  if (boxes.length === 1) {
    return boxes[0].checked ? "true" : "false";
  }
  if (boxes.length > 1) {
    return Array.from(boxes).filter((b) => b.checked).map((b) => b.value).sort().join(", ");
  }
  const input = el.querySelector("input, select, textarea");
  return input ? input.value : "";
}

// writtenValue is a value of a field as the server gives it, written as
// fieldValue writes it: a group's values are sorted, as their order means
// nothing.
function writtenValue(el, value) {
  if (el.querySelectorAll("input[type=checkbox]").length > 1) {
    return value.split(",").map((v) => v.trim()).filter((v) => v !== "").sort().join(", ");
  }
  return value;
}

function setFieldValue(el, value) {
  const boxes = el.querySelectorAll("input[type=checkbox]");
  if (boxes.length === 1) {
    boxes[0].checked = value === "true";
    return;
  }
  if (boxes.length > 1) {
    const on = value.split(",").map((v) => v.trim());
    boxes.forEach((b) => {
      b.checked = on.includes(b.value);
    });
    return;
  }
  const input = el.querySelector("input, select, textarea");
  if (input) {
    input.value = value;
  }
}

// setsPrivileged reports whether provider options text, one name=value
// per line, sets runtime=privileged, reading the lines as the server
// does: names and values trimmed (tplpages.go Privileged).
function setsPrivileged(text) {
  return text.split("\n").some((line) => {
    const at = line.indexOf("=");
    return at >= 0 && line.slice(0, at).trim() === "runtime" && line.slice(at + 1).trim() === "privileged";
  });
}

// fieldName is a key as people read it: pause.holds_lifetime is "pause
// holds lifetime".
function fieldName(key) {
  return key.replace(/[._]/g, " ");
}

// stateText is a field's value for the list of changes, saying when it
// inherits it.
function stateText(value, set) {
  return (value === "" ? "empty" : value) + (set ? "" : " (default)");
}

document.addEventListener("alpine:init", () => {
  Alpine.data("templateEditor", () => ({
    changes: 0,
    changedKeys: [],
    // diff is each changed field as { name, was, now }, and what
    // publishing removes.
    diff: [],
    leaving: false,
    // privileged shows the warning that a privileged server is root on
    // its host.
    privileged: false,
    // dockerRoot shows the warning that devcontainers put the owner in
    // the docker group, which is root on the server, though the
    // template gives them no sudo (tplpages.go DockerRoot).
    dockerRoot: false,

    init() {
      this.initialName = this.$refs.name ? this.$refs.name.dataset.published || "" : "";
      this.initial = {};
      this.fields().forEach((el) => {
        this.initial[el.dataset.key] = { value: writtenValue(el, el.dataset.published || ""), set: el.dataset.publishedSet === "true" };
      });
      this.recount();
      // Back can show the page as it was left, or fill the edits in anew.
      window.addEventListener("pageshow", () => {
        this.leaving = false;
        if (this.$refs.publish && this.$refs.publish.open) {
          this.closePublish();
        }
        this.fields().forEach((el) => {
          if (fieldValue(el) !== writtenValue(el, el.dataset.default || "")) {
            el.classList.add("tf-set");
          }
        });
        this.recount();
      });
      const invalid = this.$root.querySelector("[aria-invalid=true]");
      if (invalid) {
        invalid.focus();
      }
      window.addEventListener("beforeunload", (event) => {
        if (this.changes > 0 && !this.leaving) {
          event.preventDefault();
        }
      });
    },

    fields() {
      // $root is the form; $el would be the element whose handler runs,
      // such as a reset button.
      return Array.from(this.$root.querySelectorAll(".tf[data-key]"));
    },

    get hasChanges() {
      return this.changes > 0;
    },

    // nothing says that publishing would change nothing.
    get nothing() {
      return !this.hasDiff && this.$root.dataset.broken === undefined;
    },

    get hasDiff() {
      return this.diff.length > 0;
    },

    get changesLabel() {
      return this.changes === 1 ? "1 unpublished change" : this.changes + " unpublished changes";
    },

    get changedSummary() {
      if (this.changedKeys.length === 0) {
        return "Changed: nothing";
      }
      return "Changed: " + this.changedKeys.join(", ");
    },

    // changed marks an edited field as set and counts the changes.
    changed(event) {
      const field = event && event.target && event.target.closest ? event.target.closest(".tf[data-key]") : null;
      if (field) {
        field.classList.add("tf-set");
      }
      this.recount();
    },

    // inherit resets the field of the clicked button to the default.
    inherit(event) {
      const field = event.currentTarget.closest(".tf[data-key]");
      setFieldValue(field, field.dataset.default);
      field.classList.remove("tf-set");
      this.recount();
    },

    recount() {
      const inherit = [];
      const fields = [];
      const keys = [];
      const diff = [];
      const checked = {};
      this.fields().forEach((el) => {
        const key = el.dataset.key;
        const set = el.classList.contains("tf-set");
        const value = fieldValue(el);
        fields.push(key);
        if (!set) {
          inherit.push(key);
        }
        if (key === "provider_options") {
          this.privileged = setsPrivileged(value);
        }
        checked[key] = value === "true";
        const was = this.initial[key];
        if (was && (was.value !== value || was.set !== set)) {
          keys.push(set ? fieldName(key) + " (" + (value === "" ? "empty" : value) + ")" : fieldName(key) + " (inherits)");
          diff.push({ name: el.dataset.name, was: stateText(was.value, was.set), now: stateText(value, set) });
        }
      });
      if (this.$refs.name && this.$refs.name.value !== this.initialName) {
        keys.unshift("name (" + this.$refs.name.value + ")");
        diff.unshift({ name: "Name", was: this.initialName, now: this.$refs.name.value });
      }
      this.$root.querySelectorAll("[data-unknown]").forEach((el) => {
        diff.push({ name: el.dataset.unknown, was: "set", now: "removed" });
      });
      this.dockerRoot = checked.devcontainers === true && checked.sudo === false;
      this.$refs.inherit.value = inherit.join(" ");
      this.$refs.fields.value = fields.join(" ");
      this.changedKeys = keys;
      this.diff = diff;
      this.changes = keys.length;
    },

    openPublish() {
      this.recount();
      // The browser can't point at a field behind the dialog.
      if (this.$root.reportValidity()) {
        this.$refs.publish.showModal();
      }
    },

    closePublish() {
      this.$refs.publish.close();
    },

    submitting() {
      this.recount();
      this.leaving = true;
    },
  }));
});
