// The session player (PRD §14.4): asciinema-player, loaded only on that
// page, as this file is, plays the recording the player element's
// data-cast names. Its timeline marks the recording's markers, which
// Tidepool writes for the session's events; the player's own keys
// (space, arrows, digits, [ and ]) work once it has focus. Search in the session finds where words
// appear in the recording and jumps the player there.

// The player's colors, from the terminal tokens in 00-base.css (the
// bright colors repeat the normal ones but for black and white).
const playerColors = {
  foreground: "--term-fg",
  background: "--term-bg",
  0: "--term-black",
  1: "--term-red",
  2: "--term-green",
  3: "--term-yellow",
  4: "--term-blue",
  5: "--term-magenta",
  6: "--term-cyan",
  7: "--term-white",
  8: "--term-bright-black",
  9: "--term-red",
  10: "--term-green",
  11: "--term-yellow",
  12: "--term-blue",
  13: "--term-magenta",
  14: "--term-cyan",
  15: "--term-bright-white",
};

// hex returns a computed "rgb(r, g, b)" color as #rrggbb, which is what
// the player parses.
function hex(rgb) {
  const parts = rgb.match(/\d+/g) || ["0", "0", "0"];
  return "#" + parts.slice(0, 3).map((n) => Number(n).toString(16).padStart(2, "0")).join("");
}

// themePlayer gives the player its colors: the player reads them as
// plain colors from its "tidepool" theme's custom properties, so each
// token is resolved for the current theme through a probe element in el
// and the theme added as a constructed stylesheet, over the player's
// own defaults.
function themePlayer(el) {
  const probe = document.createElement("span");
  el.appendChild(probe);
  const props = Object.entries(playerColors).map(([name, token]) => {
    probe.style.color = `var(${token})`;
    return `--term-color-${name}: ${hex(getComputedStyle(probe).color)};`;
  });
  probe.remove();
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(`.ap-player.asciinema-player-theme-tidepool { ${props.join(" ")} }`);
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
}

function startPlayer() {
  const el = document.getElementById("session-player");
  if (!el || !window.AsciinemaPlayer) {
    return;
  }
  themePlayer(el);
  const opts = {
    fit: "width",
    theme: "tidepool",
    terminalFontFamily: getComputedStyle(document.documentElement).getPropertyValue("--font-mono"),
    idleTimeLimit: 2,
    preload: true,
  };
  const start = Number(el.dataset.start);
  if (el.dataset.start && start >= 0) {
    opts.startAt = start;
  }
  const player = window.AsciinemaPlayer.create(el.dataset.cast, el, opts);
  startSearch(player);
}

// clockTime says seconds into a recording as m:ss or h:mm:ss.
function clockTime(at) {
  const t = Math.floor(at);
  const h = Math.floor(t / 3600);
  const m = Math.floor((t % 3600) / 60);
  const s = String(t % 60).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`;
}

// startSearch runs search in the session (PRD §7.30.1, §14.4): the
// matches of the words typed, from GET /api/sessions/{id}/matches, with
// ‹ and › to step through them, each jumping the player to where it
// starts and showing it with the matched words marked. A search the
// page was opened with runs at once, without moving the player from
// the match it started at.
function startSearch(player) {
  const card = document.querySelector("[data-session-search]");
  const form = document.getElementById("session-search");
  if (!card || !form) {
    return;
  }
  const input = form.elements.namedItem("q");
  const count = form.querySelector("[data-count]");
  const prev = form.querySelector("[data-prev]");
  const next = form.querySelector("[data-next]");
  const snippet = card.querySelector("[data-snippet]");
  let matches = [];
  let current = -1;

  function show(i, seek) {
    current = i;
    const m = matches[i];
    count.textContent = `${i + 1} of ${matches.length}`;
    snippet.replaceChildren(document.createTextNode(`${clockTime(m.at)}  `));
    for (const part of m.parts) {
      if (part.hit) {
        const mark = document.createElement("mark");
        mark.textContent = part.text;
        snippet.appendChild(mark);
      } else {
        snippet.appendChild(document.createTextNode(part.text));
      }
    }
    snippet.hidden = false;
    if (seek) {
      player.seek(m.at);
    }
  }

  async function run(seek) {
    const q = input.value.trim();
    matches = [];
    current = -1;
    snippet.hidden = true;
    prev.disabled = next.disabled = true;
    if (!q) {
      count.textContent = "";
      return;
    }
    count.textContent = "Searching…";
    let body;
    try {
      const resp = await fetch(`${form.dataset.matches}?q=${encodeURIComponent(q)}`, { headers: { Accept: "application/json" } });
      body = await resp.json();
      if (!resp.ok) {
        count.textContent = (body.error && body.error.message) || "The search failed.";
        return;
      }
    } catch {
      count.textContent = "The search failed.";
      return;
    }
    matches = body.matches || [];
    if (!body.indexed) {
      count.textContent = "This recording isn't searchable yet.";
      return;
    }
    if (matches.length === 0) {
      count.textContent = "No matches";
      return;
    }
    prev.disabled = next.disabled = matches.length < 2;
    // Opened from a match, the player starts there: show that one.
    const start = Number(document.getElementById("session-player").dataset.start || 0);
    const at = seek ? 0 : Math.max(0, matches.findLastIndex((m) => m.at <= start));
    show(at, seek);
  }

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    run(true);
  });
  prev.addEventListener("click", () => show((current - 1 + matches.length) % matches.length, true));
  next.addEventListener("click", () => show((current + 1) % matches.length, true));
  card.hidden = false;
  if (input.value.trim()) {
    run(false);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startPlayer);
} else {
  startPlayer();
}
