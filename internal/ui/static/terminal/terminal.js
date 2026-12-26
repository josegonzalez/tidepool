// The web terminal (PRD §7.14): xterm.js, loaded only on its page, over
// the WebSocket the screen's data-socket names (internal/terminal). The
// user's input goes as binary messages and the terminal's size as a
// resize message; the output comes back as binary messages, and an exit
// message ends the session, after which Reconnect opens a new one. Input
// is gathered for an animation frame and sent in messages of at most
// terminalChunk bytes, so fast mouse motion is a few messages a second
// and a long paste fits the server's message limit. The key bar sends
// what mobile keyboards lack; Ctrl and Alt apply to the next key typed,
// from the bar or the keyboard, never to a paste, a mouse report or
// xterm.js's own replies.

// The terminal's colors, from the terminal tokens in 00-base.css.
const terminalColors = {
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

// terminalTheme resolves the tokens for the current theme through a
// probe element in el.
function terminalTheme(el) {
  const probe = document.createElement("span");
  el.appendChild(probe);
  const theme = {};
  for (const [name, token] of Object.entries(terminalColors)) {
    probe.style.color = `var(${token})`;
    theme[name] = getComputedStyle(probe).color;
  }
  probe.remove();
  return theme;
}

// terminalChunk is the most input sent in one message, well under the
// server's 64KiB message limit.
const terminalChunk = 32 << 10;

// The key bar's keys that send a fixed sequence.
const terminalKeys = { esc: "\x1b", tab: "\t", pipe: "|", tilde: "~", slash: "/" };
const terminalArrows = { up: "A", down: "B", right: "C", left: "D" };

// withCtrl is a key as Ctrl makes it: a letter or one of @[\]^_ becomes
// its control character, and a space NUL.
function withCtrl(data) {
  if (data === " ") {
    return "\x00";
  }
  const c = data.toUpperCase().charCodeAt(0);
  return c >= 64 && c <= 95 ? String.fromCharCode(c - 64) : data;
}

// modifiedArrow is an arrow key's sequence with Ctrl and Alt, in xterm's
// form: CSI 1 ; 1+(Alt 2)+(Ctrl 4) letter.
function modifiedArrow(letter, ctrl, alt) {
  return `\x1b[1;${1 + (alt ? 2 : 0) + (ctrl ? 4 : 0)}${letter}`;
}

// singleKey reports whether input is one key: one character, or an arrow
// key's sequence, whose letter it returns.
function singleKey(data) {
  if ([...data].length === 1) {
    return { char: data };
  }
  const arrow = /^\x1b[[O]([ABCD])$/.exec(data);
  return arrow ? { arrow: arrow[1] } : null;
}

// openLink opens a link that a program wrote in the terminal, once the user
// agrees to its address. One to Tidepool itself isn't opened, since a page
// here can act on the visit alone, and no other learns where it came from.
function openLink(event, text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    return;
  }
  if (url.hostname === location.hostname) {
    window.alert(`This link leads to Tidepool itself, so the terminal doesn't open it:\n\n${url.href}`);
    return;
  }
  if (window.confirm(`Do you want to open this link? A program in the terminal wrote it.\n\n${url.href}`)) {
    window.open(url.href, "_blank", "noopener,noreferrer");
  }
}

function startTerminal() {
  const el = document.getElementById("terminal");
  if (!el || !window.Terminal || !window.FitAddon) {
    return;
  }
  const page = el.closest("[data-terminal-page]");
  const stateEl = page.querySelector("[data-terminal-state]");
  const announceEl = page.querySelector("[data-terminal-announce]");
  const reconnect = page.querySelector("[data-terminal-reconnect]");
  const keys = page.querySelector("[data-terminal-keys]");

  const term = new window.Terminal({
    cursorBlink: true,
    fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--font-mono"),
    fontSize: 14,
    linkHandler: { activate: openLink },
    scrollback: 5000,
    theme: terminalTheme(el),
  });
  // The colors follow the theme: the system's light or dark, and the
  // theme switch.
  const retheme = () => {
    term.options.theme = terminalTheme(el);
  };
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", retheme);
  new MutationObserver(retheme).observe(document.documentElement, { attributeFilter: ["data-theme"] });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(el);
  fit.fit();

  const encoder = new TextEncoder();
  let ws = null;
  let ended = false;
  const mods = { ctrl: false, alt: false };

  const say = (text) => {
    stateEl.textContent = text;
    announceEl.textContent = text;
  };
  const setMod = (name, on) => {
    mods[name] = on;
    keys.querySelector(`[data-key="${name}"]`).setAttribute("aria-pressed", String(on));
  };
  // Input waits in queue for the next animation frame, then goes in
  // messages of at most terminalChunk bytes, in order.
  let queue = [];
  let queued = 0;
  let scheduled = false;
  const flush = () => {
    scheduled = false;
    const parts = queue;
    queue = [];
    const all = new Uint8Array(queued);
    queued = 0;
    let at = 0;
    for (const part of parts) {
      all.set(part, at);
      at += part.length;
    }
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      return;
    }
    for (let i = 0; i < all.length; i += terminalChunk) {
      ws.send(all.subarray(i, i + terminalChunk));
    }
  };
  const sendBytes = (bytes) => {
    if (!ws || ws.readyState !== WebSocket.OPEN || bytes.length === 0) {
      return;
    }
    queue.push(bytes);
    queued += bytes.length;
    if (!scheduled) {
      scheduled = true;
      // A hidden page gets no animation frames; xterm.js may still
      // answer the server there.
      if (document.hidden) {
        setTimeout(flush, 16);
      } else {
        requestAnimationFrame(flush);
      }
    }
  };
  const send = (data) => sendBytes(encoder.encode(data));
  // typed sends one key typed, with the pending modifiers applied.
  const typed = (key) => {
    const { ctrl, alt } = mods;
    setMod("ctrl", false);
    setMod("alt", false);
    if (key.arrow) {
      send(ctrl || alt ? modifiedArrow(key.arrow, ctrl, alt) : key.seq);
      return;
    }
    const data = ctrl ? withCtrl(key.char) : key.char;
    send(alt ? "\x1b" + data : data);
  };
  // A paste is never modified: it is marked while xterm.js handles it.
  let pasting = false;
  el.addEventListener(
    "paste",
    () => {
      pasting = true;
      setTimeout(() => {
        pasting = false;
      });
    },
    true,
  );
  const onData = (data) => {
    const key = (mods.ctrl || mods.alt) && !pasting ? singleKey(data) : null;
    if (key) {
      typed({ ...key, seq: data });
      return;
    }
    send(data);
  };
  const sendSize = () => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
    }
  };
  const end = (text) => {
    if (ended) {
      return;
    }
    ended = true;
    term.options.disableStdin = true;
    say(text);
    reconnect.hidden = false;
  };

  const connect = () => {
    ended = false;
    term.options.disableStdin = false;
    reconnect.hidden = true;
    say("Connecting…");
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    const query = new URLSearchParams({ cols: String(term.cols), rows: String(term.rows) });
    // A shell on the server itself rather than its devcontainer.
    if (el.dataset.host === "true") query.set("host", "true");
    // The login on a registered host.
    if (el.dataset.login) query.set("login", el.dataset.login);
    const sock = new WebSocket(`${scheme}//${location.host}${el.dataset.socket}?${query}`);
    ws = sock;
    sock.binaryType = "arraybuffer";
    // The WebSocket opens before the gateway has reached the machine, so it
    // is connected once something comes from there.
    let connected = false;
    // An earlier socket's events, arriving after Reconnect, are ignored.
    sock.addEventListener("open", () => {
      if (ws === sock) {
        term.focus();
      }
    });
    sock.addEventListener("message", (ev) => {
      if (ws !== sock) {
        return;
      }
      if (typeof ev.data !== "string") {
        if (!connected) {
          connected = true;
          say("Connected");
        }
        term.write(new Uint8Array(ev.data));
        return;
      }
      const msg = JSON.parse(ev.data);
      if (msg.type === "exit") {
        end(msg.status === undefined ? "Session ended" : `Session ended: exit ${msg.status}`);
      }
    });
    sock.addEventListener("close", () => ws === sock && end("Disconnected"));
  };

  term.onData(onData);
  // Binary input, such as X10 mouse reports, is bytes, one per character.
  term.onBinary((data) => sendBytes(Uint8Array.from(data, (c) => c.charCodeAt(0))));
  term.onResize(sendSize);
  let pending = 0;
  const refit = () => {
    clearTimeout(pending);
    pending = setTimeout(() => fit.fit(), 100);
  };
  window.addEventListener("resize", refit);
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", refit);
  }

  // A key bar press keeps the focus, and so the keyboard, where it is.
  keys.addEventListener("pointerdown", (ev) => ev.preventDefault());
  keys.addEventListener("click", (ev) => {
    const key = ev.target.closest("[data-key]");
    if (!key) {
      return;
    }
    const name = key.dataset.key;
    if (name === "ctrl" || name === "alt") {
      setMod(name, !mods[name]);
      return;
    }
    if (name === "hide") {
      term.blur();
      return;
    }
    if (terminalArrows[name]) {
      const letter = terminalArrows[name];
      typed({ arrow: letter, seq: (term.modes.applicationCursorKeysMode ? "\x1bO" : "\x1b[") + letter });
      return;
    }
    typed({ char: terminalKeys[name] });
  });

  reconnect.addEventListener("click", () => {
    term.write("\r\n");
    connect();
  });
  connect();
}

// askFirst starts the terminal once the user clicks Connect, where the
// page asks (host-terminal.html), and at once elsewhere.
function askFirst() {
  const ask = document.querySelector("[data-terminal-ask]");
  if (!ask) {
    startTerminal();
    return;
  }
  ask.querySelector("[data-terminal-connect]").addEventListener("click", () => {
    ask.remove();
    document.querySelector("[data-terminal-page]").hidden = false;
    startTerminal();
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", askFirst);
} else {
  askFirst();
}
