// The activity feed's live entries and times (templates/partials/activity.html).

const entryIdPattern = /^activity-entry-(\d+)$/;

function entryNumber(el) {
  const match = entryIdPattern.exec(el.id);
  return match ? Number(match[1]) : 0;
}

// Places a live entry in the list by its id, newest first, instead of
// letting htmx put it at the top, so entries published at the same time
// never show out of order. An entry already in the list is dropped: the
// stream replays entries recorded while the page was read, and after a
// reconnect that starts again from the page's cursor. An entry older than
// every one shown, while "Load more" is there, is left for that page.
document.addEventListener("htmx:sseBeforeMessage", (event) => {
  const list = event.target;
  if (list.id !== "activity-list") {
    return;
  }
  event.preventDefault();
  const template = document.createElement("template");
  template.innerHTML = event.detail.data || "";
  const entry = template.content.firstElementChild;
  const number = entry ? entryNumber(entry) : 0;
  if (number === 0 || document.getElementById(entry.id)) {
    return;
  }
  const older = Array.from(list.querySelectorAll(".feed-entry")).find((el) => entryNumber(el) < number);
  const more = list.querySelector(".feed-more");
  if (older) {
    list.insertBefore(entry, older);
  } else if (more) {
    return;
  } else {
    list.appendChild(entry);
  }
  entry.classList.add("feed-entry-new");
  localizeTimes(entry);
});

// Entry times are rendered in UTC; show them in the browser's time zone,
// with the day when it isn't today, and the seconds when data-local is
// "seconds", as in a server's progress log.
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const secondsFormat = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});
const dayFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });

function localizeTimes(root) {
  const today = new Date().toDateString();
  root.querySelectorAll("time[data-local]").forEach((el) => {
    const at = new Date(el.getAttribute("datetime"));
    if (Number.isNaN(at.getTime())) {
      return;
    }
    let text = (el.getAttribute("data-local") === "seconds" ? secondsFormat : timeFormat).format(at);
    if (at.toDateString() !== today) {
      text = dayFormat.format(at) + " " + text;
    }
    el.textContent = text;
    el.title = at.toLocaleString();
    el.removeAttribute("data-local");
  });
}

document.addEventListener("htmx:load", (event) => localizeTimes(event.detail.elt));
