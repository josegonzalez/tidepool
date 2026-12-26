// The access pages (templates/pages/access.html and access-ask.html).

// The open tab can be off the screen on phones, where the tabs scroll.
document.querySelector("[data-show-tab] .active")?.scrollIntoView({ block: "nearest", inline: "nearest" });

// Picking a host swaps the logins that can be had there. What was picked or
// typed while the answer was on its way stays, and the name of another
// account also over a host that takes none.
(() => {
  let was = null;
  let other = "";
  const logins = () => document.querySelector("[data-keep-login]");
  const field = (name) => logins()?.querySelector(`[name="${name}"]`);

  document.addEventListener("htmx:beforeSwap", (event) => {
    if (!event.target.matches("[data-keep-login]")) {
      return;
    }
    other = field("other_login")?.value ?? other;
    was = { login: logins().querySelector("[name=login]:checked")?.value, sudo: field("sudo")?.checked };
  });

  document.addEventListener("htmx:afterSwap", () => {
    if (was === null) {
      return;
    }
    const { login, sudo } = was;
    was = null;
    logins().querySelectorAll("[name=login]").forEach((radio) => {
      if (radio.value === login) {
        radio.checked = true;
      }
    });
    if (field("other_login")) {
      field("other_login").value = other;
    }
    if (field("sudo") && sudo !== undefined) {
      field("sudo").checked = sudo;
    }
  });
})();

// The hosts shown for some labels go once the form is for something else.
// The button stays the same one: replacing it would lose a click on it that
// began in the field.
document.addEventListener("input", (event) => {
  if (!event.target.matches("[name=target], [name=host], [name=labels]")) {
    return;
  }
  document.getElementById("access-covered")?.replaceChildren();
  const button = document.getElementById("access-submit");
  if (button) {
    button.textContent = button.dataset.plain;
  }
});
