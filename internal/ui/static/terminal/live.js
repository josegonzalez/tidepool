// The live view (PRD §7.17.2): xterm.js, loaded only on its page, over
// the live WebSocket the screen's data-socket names (internal/terminal).
// The session's output comes as binary messages and its terminal size,
// which the view keeps, as size messages; status messages say what the
// join waits for, joined that it is in, and end why it ended. A watcher's
// terminal takes no input; a read-write joiner's keys go as binary
// messages, gathered for an animation frame as the web terminal's are.

const liveColors = {
  foreground: "--term-fg",
  background: "--term-bg",
  cursor: "--term-fg",
  black: "--term-black",
  red: "--term-red",
  green: "--term-green",
  yellow: "--term-yellow",
  blue: "--term-blue",
  magenta: "--term-magenta",
  cyan: "--term-cyan",
  white: "--term-white",
  brightBlack: "--term-bright-black",
  brightRed: "--term-red",
  brightGreen: "--term-green",
  brightYellow: "--term-yellow",
  brightBlue: "--term-blue",
  brightMagenta: "--term-magenta",
  brightCyan: "--term-cyan",
  brightWhite: "--term-bright-white",
};

// liveSize bounds a size message's columns or rows to 1-500, as the
// server does, so a bad one can't make xterm.js allocate a huge buffer.
function liveSize(n) {
  return Math.min(Math.max(Math.trunc(Number(n)) || 1, 1), 500);
}

function liveTheme(el) {
  const probe = document.createElement("span");
  el.appendChild(probe);
  const theme = {};
  for (const [name, token] of Object.entries(liveColors)) {
    probe.style.color = `var(${token})`;
    theme[name] = getComputedStyle(probe).color;
  }
  probe.remove();
  return theme;
}

const liveChunk = 32 << 10;

function startLive() {
  const el = document.getElementById("live-terminal");
  if (!el || !window.Terminal) {
    return;
  }
  const page = el.closest("[data-live-page]");
  const stateEl = page.querySelector("[data-terminal-state]");
  const announceEl = page.querySelector("[data-terminal-announce]");
  const write = el.dataset.write === "true";

  const term = new window.Terminal({
    cursorBlink: write,
    disableStdin: true,
    fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--font-mono"),
    fontSize: 14,
    scrollback: 5000,
    theme: liveTheme(el),
  });
  const retheme = () => {
    term.options.theme = liveTheme(el);
  };
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", retheme);
  new MutationObserver(retheme).observe(document.documentElement, { attributeFilter: ["data-theme"] });
  term.open(el);

  const say = (text) => {
    stateEl.textContent = text;
    announceEl.textContent = text;
  };
  const encoder = new TextEncoder();
  let ended = false;
  const scheme = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${scheme}//${location.host}${el.dataset.socket}`);
  ws.binaryType = "arraybuffer";

  let queue = [];
  let queued = 0;
  let scheduled = false;
  const flush = () => {
    scheduled = false;
    const all = new Uint8Array(queued);
    let at = 0;
    for (const part of queue) {
      all.set(part, at);
      at += part.length;
    }
    queue = [];
    queued = 0;
    if (ws.readyState !== WebSocket.OPEN) {
      return;
    }
    for (let i = 0; i < all.length; i += liveChunk) {
      ws.send(all.subarray(i, i + liveChunk));
    }
  };
  const sendBytes = (bytes) => {
    if (ws.readyState !== WebSocket.OPEN || bytes.length === 0) {
      return;
    }
    queue.push(bytes);
    queued += bytes.length;
    if (!scheduled) {
      scheduled = true;
      if (document.hidden) {
        setTimeout(flush, 16);
      } else {
        requestAnimationFrame(flush);
      }
    }
  };
  if (write) {
    term.onData((data) => sendBytes(encoder.encode(data)));
    term.onBinary((data) => sendBytes(Uint8Array.from(data, (c) => c.charCodeAt(0))));
  }

  const end = (text) => {
    if (ended) {
      return;
    }
    ended = true;
    term.options.disableStdin = true;
    say(text);
  };
  ws.addEventListener("message", (ev) => {
    if (typeof ev.data !== "string") {
      term.write(new Uint8Array(ev.data));
      return;
    }
    const msg = JSON.parse(ev.data);
    switch (msg.type) {
      case "status":
        say(msg.message);
        break;
      case "joined": {
        const how = msg.silent ? "silently" : msg.write ? "read-write" : "view-only";
        say(`Watching ${msg.user} on ${msg.server} (${how})`);
        if (msg.write) {
          term.options.disableStdin = false;
          term.focus();
        }
        break;
      }
      case "size":
        term.resize(liveSize(msg.cols), liveSize(msg.rows));
        break;
      case "end":
        end(msg.reason ? `Ended: ${msg.reason}` : "You left the session");
        break;
    }
  });
  ws.addEventListener("close", () => end("Disconnected"));
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startLive);
} else {
  startLive();
}
