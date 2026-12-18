package ui

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The colour tokens in 00-base.css must give every text and background
// pair the UI uses WCAG AA contrast in both themes (PRD §8.8): 4.5:1 for
// text, 3:1 for the marks that carry meaning without text (state dots,
// the focus ring). Each pair names its tokens; a translucent background
// is laid over the surface it sits on first. Adapted from Logpond's.

type rgba struct{ r, g, b, a float64 }

var (
	tokenDeclPattern = regexp.MustCompile(`(--[a-z0-9-]+)\s*:\s*([^;]+);`)
	varOnlyPattern   = regexp.MustCompile(`^var\((--[a-z0-9-]+)\)$`)
	rgbaPattern      = regexp.MustCompile(`^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*(?:,\s*([\d.]+)\s*)?\)$`)
)

// themeTokens reads the :root block of 00-base.css and returns its colour
// tokens resolved for one theme ("light" or "dark").
func themeTokens(t *testing.T, theme string) map[string]rgba {
	t.Helper()
	files, err := fsGlobAll("static/css")
	if err != nil {
		t.Fatal(err)
	}
	src := files["static/css/00-base.css"]
	start := strings.Index(src, ":root {")
	if start < 0 {
		t.Fatal("00-base.css has no :root block")
	}
	block := src[start:]
	block = block[:strings.Index(block, "\n}")]
	raw := map[string]string{}
	for _, m := range tokenDeclPattern.FindAllStringSubmatch(block, -1) {
		raw[m[1]] = strings.TrimSpace(m[2])
	}
	var resolve func(name string, depth int) (string, bool)
	resolve = func(name string, depth int) (string, bool) {
		v, ok := raw[name]
		if !ok || depth > 8 {
			return "", false
		}
		if inner, ok := strings.CutPrefix(v, "light-dark("); ok {
			parts := splitTopLevel(strings.TrimSuffix(inner, ")"))
			if len(parts) != 2 {
				t.Fatalf("%s: light-dark() needs two colours, got %q", name, v)
			}
			v = parts[0]
			if theme == "dark" {
				v = parts[1]
			}
		}
		if m := varOnlyPattern.FindStringSubmatch(v); m != nil {
			return resolve(m[1], depth+1)
		}
		return strings.TrimSpace(v), true
	}
	out := map[string]rgba{}
	for name := range raw {
		if v, ok := resolve(name, 0); ok {
			if c, ok := parseColor(v); ok {
				out[name] = c
			}
		}
	}
	return out
}

// splitTopLevel splits at commas outside parentheses.
func splitTopLevel(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i, c := range s {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(parts, strings.TrimSpace(s[start:]))
}

func parseColor(v string) (rgba, bool) {
	if strings.HasPrefix(v, "#") && len(v) == 7 {
		n, err := strconv.ParseUint(v[1:], 16, 32)
		if err != nil {
			return rgba{}, false
		}
		return rgba{float64(n >> 16 & 0xff), float64(n >> 8 & 0xff), float64(n & 0xff), 1}, true
	}
	if m := rgbaPattern.FindStringSubmatch(v); m != nil {
		c := rgba{a: 1}
		c.r, _ = strconv.ParseFloat(m[1], 64)
		c.g, _ = strconv.ParseFloat(m[2], 64)
		c.b, _ = strconv.ParseFloat(m[3], 64)
		if m[4] != "" {
			c.a, _ = strconv.ParseFloat(m[4], 64)
		}
		return c, true
	}
	return rgba{}, false
}

// over lays c on an opaque base.
func over(c, base rgba) rgba {
	return rgba{c.r*c.a + base.r*(1-c.a), c.g*c.a + base.g*(1-c.a), c.b*c.a + base.b*(1-c.a), 1}
}

func luminance(c rgba) float64 {
	ch := func(v float64) float64 {
		v /= 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(c.r) + 0.7152*ch(c.g) + 0.0722*ch(c.b)
}

func contrastRatio(a, b rgba) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func TestContrastRatio(t *testing.T) {
	t.Parallel()
	black, white := rgba{0, 0, 0, 1}, rgba{255, 255, 255, 1}
	if got := contrastRatio(black, white); math.Abs(got-21) > 1e-9 {
		t.Errorf("black on white = %.2f, want 21", got)
	}
	grey, _ := parseColor("#767676")
	if got := contrastRatio(grey, white); math.Abs(got-4.54) > 0.01 {
		t.Errorf("#767676 on white = %.3f, want 4.54", got)
	}
	half, _ := parseColor("rgba(0, 0, 0, 0.5)")
	if got := over(half, white); math.Round(got.r) != 128 {
		t.Errorf("50%% black over white = %v, want 128 grey", got)
	}
	if _, ok := parseColor("#zzzzzz"); ok {
		t.Error("#zzzzzz parsed")
	}
	if _, ok := parseColor("red"); ok {
		t.Error("red parsed")
	}
}

// contrastPair is fg on bg, where bg is laid over base when it is
// translucent.
type contrastPair struct {
	fg, bg, base string
	min          float64
}

func TestThemeContrast(t *testing.T) {
	t.Parallel()
	const text, mark = 4.5, 3.0
	var pairs []contrastPair
	textOn := func(fgs []string, bgs ...string) {
		for _, fg := range fgs {
			for _, bg := range bgs {
				pairs = append(pairs, contrastPair{fg: fg, bg: bg, base: "--bg-surface", min: text})
			}
		}
	}
	// Body and muted text on every surface they appear on.
	textOn([]string{"--text-body", "--text-muted"}, "--bg-page", "--bg-surface", "--bg-panel", "--bg-field", "--bg-row-hover", "--accent-soft")
	// The terminal's and the player's colours on their panel.
	textOn([]string{"--term-fg", "--term-red", "--term-green", "--term-yellow", "--term-blue", "--term-magenta", "--term-cyan",
		"--term-white", "--term-bright-black"}, "--term-bg")
	// Links and state and status words.
	textOn([]string{"--link", "--text-ok", "--text-info", "--text-warn", "--text-danger"}, "--bg-page", "--bg-surface", "--bg-panel")
	pairs = append(pairs,
		// The primary button.
		contrastPair{fg: "--accent-on", bg: "--accent-fill", min: text},
		// The top bar's links, name and buttons.
		contrastPair{fg: "--masthead-ink", bg: "--masthead", min: text},
		contrastPair{fg: "--masthead-ink-strong", bg: "--masthead", min: text},
		contrastPair{fg: "--masthead-ink-strong", bg: "--masthead-on", base: "--masthead", min: text},
		// The amber and red timer chips.
		contrastPair{fg: "--text-warn", bg: "--warn-bg", base: "--bg-surface", min: text},
		contrastPair{fg: "--text-danger", bg: "--danger-bg", base: "--bg-surface", min: text},
		// State dots and the focus ring's edge: 3:1 non-text.
		contrastPair{fg: "--status-ok", bg: "--bg-surface", min: mark},
		contrastPair{fg: "--status-info", bg: "--bg-surface", min: mark},
		contrastPair{fg: "--status-warn", bg: "--bg-surface", min: mark},
		contrastPair{fg: "--status-danger", bg: "--bg-surface", min: mark},
		contrastPair{fg: "--status-idle", bg: "--bg-surface", min: mark},
		contrastPair{fg: "--accent-fill", bg: "--bg-page", min: mark},
		contrastPair{fg: "--accent-fill", bg: "--bg-surface", min: mark},
		contrastPair{fg: "--accent-fill", bg: "--accent-soft", min: mark},
	)

	for _, theme := range []string{"light", "dark"} {
		tokens := themeTokens(t, theme)
		get := func(name string) rgba {
			c, ok := tokens[name]
			if !ok {
				t.Fatalf("%s: token %s is not a colour in 00-base.css", theme, name)
			}
			return c
		}
		for _, p := range pairs {
			bg := get(p.bg)
			if bg.a < 1 {
				bg = over(bg, get(p.base))
			}
			fg := get(p.fg)
			if fg.a < 1 {
				fg = over(fg, bg)
			}
			ratio := contrastRatio(fg, bg)
			name := fmt.Sprintf("%s: %s on %s", theme, p.fg, p.bg)
			if ratio < p.min {
				t.Errorf("%s = %.2f:1, want at least %.1f:1", name, ratio, p.min)
			} else if testing.Verbose() {
				t.Logf("%s = %.2f:1", name, ratio)
			}
		}
	}
}
