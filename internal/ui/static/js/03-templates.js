// The template editor (templates/pages/template.html). Each field is a
// .tf element with data-key and data-default; .tf-set marks a field the
// version sets, and the others inherit from the global defaults. Editing
// a field sets it; its reset button makes it inherit again, which the
// form sends in the hidden "inherit" input. The unpublished changes are
// the fields whose value or inheritance differs from the current
// version's, which each field carries in data-published and
// data-published-set (the name in its data-published), so a page shown
// again after a failed save still counts the draft. Drafts live only in
// the page: leaving it with changes asks first.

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

// publishedValue is a field's value in the current version, written as
// fieldValue writes it: a group's values are sorted, as their order
// means nothing.
function publishedValue(el) {
  const value = el.dataset.published || "";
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

document.addEventListener("alpine:init", () => {
  Alpine.data("templateEditor", () => ({
    changes: 0,
    changedKeys: [],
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
        this.initial[el.dataset.key] = { value: publishedValue(el), set: el.dataset.publishedSet === "true" };
      });
      this.recount();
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
      const keys = [];
      const checked = {};
      this.fields().forEach((el) => {
        const key = el.dataset.key;
        const set = el.classList.contains("tf-set");
        const value = fieldValue(el);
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
        }
      });
      if (this.$refs.name && this.$refs.name.value !== this.initialName) {
        keys.unshift("name (" + this.$refs.name.value + ")");
      }
      this.dockerRoot = checked.devcontainers === true && checked.sudo === false;
      this.$refs.inherit.value = inherit.join(" ");
      this.changedKeys = keys;
      this.changes = keys.length;
    },

    openPublish() {
      this.recount();
      this.$refs.publish.showModal();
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
