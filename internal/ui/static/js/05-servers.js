// The servers pages (templates/pages/servers.html, server.html): the
// list and the cards reload themselves when a server changes, and a
// server's page follows its stream.

// --- a server's live progress log ----------------------------------------

// A server's page follows the server's stream (GET /api/vms/{id}/stream,
// from where the page's log was read): each progress line is appended to
// the log, and a state change, or a reset after missed events, reloads
// the panel, whose buttons and details follow the state. The stream
// lives outside the panel, so reloads and actions keep it.
const transitionalStates = ["pending", "provisioning", "bootstrapping", "stopping", "terminating"];

// The most characters of a progress line the status region says, as
// the server renders it (maxAnnounced in servers.go).
const maxAnnounced = 160;

// announced returns a line as the status region says it: its first
// line, cut to maxAnnounced characters, so a provider's error doesn't
// read its whole stderr aloud.
function announced(text) {
  const all = text.trim();
  const newline = all.indexOf("\n");
  const line = (newline < 0 ? all : all.slice(0, newline)).trim();
  const chars = Array.from(line);
  if (newline < 0 && chars.length <= maxAnnounced) {
    return line;
  }
  return chars.slice(0, maxAnnounced - 1).join("").trim() + "…";
}

// span writes a duration as the log does: 38s, 2m 5s, 1h 2m.
function span(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) {
    return s + "s";
  }
  if (s < 3600) {
    return Math.floor(s / 60) + "m " + (s % 60) + "s";
  }
  return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
}

// lineText and lineMark are a line's text and mark, as progress() in
// servers.go makes them.
function lineText(e) {
  if (e.kind === "step" && e.step) {
    return e.step + " " + e.status + (e.detail ? ": " + e.detail : "");
  }
  return e.detail || e.kind;
}

function lineMark(e, state) {
  const failed =
    e.kind === "error" ||
    (e.kind === "step" && (e.status === "failed" || e.status === "retrying")) ||
    (e.kind === "state" && e.detail.split(":")[0] === "failed");
  if (failed) {
    return "failed";
  }
  return transitionalStates.includes(state) ? "active" : "done";
}

const markSigns = { done: "✓", failed: "✗", active: "" };
const markWords = { done: "Done:", failed: "Failed:", active: "In progress:" };

function setMark(li, mark) {
  li.classList.remove("progress-done", "progress-failed", "progress-active");
  li.classList.add("progress-" + mark);
  li.querySelector(".progress-mark").textContent = markSigns[mark];
  li.querySelector(".progress-mark + .visually-hidden").textContent = markWords[mark];
}

function makeSpan(className, text) {
  const el = document.createElement("span");
  el.className = className;
  el.textContent = text;
  return el;
}

// setAfter makes li say how long until the line next, the one after it
// in the log, and marks it done if it was in progress.
function setAfter(li, next) {
  const old = li.querySelector(".progress-after");
  if (old) {
    old.previousSibling.remove();
    old.remove();
  }
  const after = makeSpan("muted progress-after", span(new Date(next.dataset.at) - new Date(li.dataset.at)));
  const time = li.querySelector(".progress-time");
  li.insertBefore(after, time);
  li.insertBefore(document.createTextNode(" "), after);
  if (li.classList.contains("progress-active")) {
    setMark(li, "done");
  }
}

// appendLine adds a progress line to the log, in id order, unless the
// log has it: the page's log and the stream overlap where the page was
// read, a reload renders lines the stream sent too, and a line may come
// after one with a higher id, since transactions publish as they commit.
function appendLine(e) {
  const panel = document.getElementById("vm-panel");
  const list = panel && panel.querySelector(".progress-log");
  if (!list) {
    return;
  }
  const lines = Array.from(list.querySelectorAll("li[data-event]"));
  if (lines.some((li) => Number(li.dataset.event) === e.id)) {
    return;
  }
  const next = lines.find((li) => Number(li.dataset.event) > e.id);
  const prev = next ? next.previousElementSibling : lines[lines.length - 1];
  const at = new Date(e.at);
  const li = document.createElement("li");
  li.className = "progress-line";
  li.dataset.event = String(e.id);
  li.dataset.at = e.at;
  const mark = makeSpan("progress-mark", "");
  mark.setAttribute("aria-hidden", "true");
  li.append(mark, makeSpan("visually-hidden", ""));
  const text = lineText(e);
  li.append(makeSpan("progress-text", text));
  const time = document.createElement("time");
  time.className = "muted progress-time";
  time.dateTime = e.at;
  time.dataset.local = "seconds";
  time.textContent = at.toISOString().slice(11, 19);
  li.append(time);
  setMark(li, lineMark(e, panel.dataset.state));
  list.insertBefore(li, next || null);
  if (prev && prev.matches("li[data-event]")) {
    setAfter(prev, li);
  }
  if (next) {
    setAfter(li, next);
  }
  localizeTimes(li);
  // The status region says the new line, briefly, without moving focus.
  const status = document.getElementById("vm-status");
  if (status) {
    const said = announced(text);
    status.dataset.said = said;
    status.textContent = said;
  }
}

// The lines the stream sent, newest last and at most maxKept, so a
// panel swapped in from a render read before a line was stored gets it
// back.
const maxKept = 200;
const streamed = [];

// reloadPanel reloads the server's panel through its hidden reload
// control, which carries what the page shows (a refusal's message). A
// state change while a reload is under way reloads again once it
// settles, so the panel ends on the last state.
let reloading = false;
let reloadAgain = false;

function reloadPanel() {
  if (reloading) {
    reloadAgain = true;
    return;
  }
  const control = document.querySelector("#vm-panel [data-reload]");
  if (control) {
    reloading = true;
    htmx.trigger(control, "vm-reload");
  }
}

function reloadDone() {
  if (!reloading) {
    return;
  }
  reloading = false;
  if (reloadAgain) {
    reloadAgain = false;
    reloadPanel();
  }
}

document.addEventListener("htmx:afterSettle", () => {
  if (!document.getElementById("vm-live")) {
    return;
  }
  streamed.forEach(appendLine);
  reloadDone();
});
document.addEventListener("htmx:responseError", reloadDone);
document.addEventListener("htmx:sendError", reloadDone);

function followServer() {
  const live = document.getElementById("vm-live");
  if (!live || typeof EventSource === "undefined") {
    return;
  }
  const source = new EventSource(live.dataset.stream);
  source.addEventListener("progress", (event) => {
    const line = JSON.parse(event.data);
    streamed.push(line);
    if (streamed.length > maxKept) {
      streamed.shift();
    }
    appendLine(line);
  });
  source.addEventListener("state", reloadPanel);
  // A warning sent, or one whose deadline moved, shows or drops the
  // banner (§7.22).
  source.addEventListener("warning", reloadPanel);
  // A session going live or ending, someone joining or leaving, or a
  // join request asked or answered changes the sessions and the join
  // requests card (§7.17.2).
  source.addEventListener("sessions", reloadPanel);
  source.addEventListener("reset", reloadPanel);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", followServer);
} else {
  followServer();
}

// --- reloads ----------------------------------------------------------------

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
