// The session player (PRD §14.4): asciinema-player, loaded only on that
// page, plays the recording the player element's data-cast names. Its
// timeline marks the recording's markers, which Tidepool writes for the
// session's events; the player's own keys (space, arrows, digits, [ and
// ]) work once it has focus.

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
  window.AsciinemaPlayer.create(el.dataset.cast, el, {
    fit: "width",
    theme: "tidepool",
    terminalFontFamily: getComputedStyle(document.documentElement).getPropertyValue("--font-mono"),
    idleTimeLimit: 2,
    preload: true,
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startPlayer);
} else {
  startPlayer();
}
