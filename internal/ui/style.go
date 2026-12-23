// Package ui has tiny ANSI helpers so pqc-scan needs no dependencies.
package ui

import (
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Enabled turns colour on or off globally.
var Enabled = true

// Unicode controls box/bar glyphs (off for dumb terminals).
var Unicode = true

// DetectColor decides whether stdout should get ANSI colour.
func DetectColor(force, disable bool) bool {
	if disable || os.Getenv("NO_COLOR") != "" {
		return false
	}
	if force || os.Getenv("FORCE_COLOR") != "" || os.Getenv("CLICOLOR_FORCE") == "1" {
		return true
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// Width returns the terminal width from $COLUMNS, defaulting to 100.
func Width() int {
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 40 {
		return c
	}
	return 100
}

func wrap(code, s string) string {
	if !Enabled || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func Bold(s string) string    { return wrap("1", s) }
func Dim(s string) string     { return wrap("2", s) }
func Italic(s string) string  { return wrap("3", s) }
func Red(s string) string     { return wrap("38;5;203", s) }
func Green(s string) string   { return wrap("38;5;114", s) }
func Yellow(s string) string  { return wrap("38;5;221", s) }
func Orange(s string) string  { return wrap("38;5;209", s) }
func Blue(s string) string    { return wrap("38;5;111", s) }
func Cyan(s string) string    { return wrap("38;5;80", s) }
func Magenta(s string) string { return wrap("38;5;177", s) }
func Gray(s string) string    { return wrap("38;5;245", s) }

// Badge renders a coloured, fixed-width label.
func Badge(label string) string {
	pad := " " + strings.ToUpper(label) + " "
	for utf8.RuneCountInString(pad) < 10 {
		pad += " "
	}
	switch strings.ToLower(label) {
	case "critical":
		return wrap("1;38;5;231;48;5;160", pad)
	case "high":
		return wrap("1;38;5;232;48;5;209", pad)
	case "medium":
		return wrap("1;38;5;232;48;5;221", pad)
	case "low":
		return wrap("38;5;232;48;5;111", pad)
	default:
		return wrap("38;5;232;48;5;250", pad)
	}
}

// SevColor colours text by severity name.
func SevColor(sev, s string) string {
	switch sev {
	case "critical":
		return Red(Bold(s))
	case "high":
		return Orange(s)
	case "medium":
		return Yellow(s)
	case "low":
		return Blue(s)
	}
	return Gray(s)
}

// Visible length without ANSI codes.
func VisibleLen(s string) int {
	n, in := 0, false
	for _, r := range s {
		switch {
		case r == '\x1b':
			in = true
		case in && r == 'm':
			in = false
		case !in:
			n++
		}
	}
	return n
}

// PadRight pads to a visible width.
func PadRight(s string, w int) string {
	if d := w - VisibleLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

// Truncate cuts a plain string to n runes with an ellipsis.
func Truncate(s string, n int) string {
	if n <= 1 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// Bar draws a score bar with a red→green gradient.
func Bar(score, width int) string {
	full := score * width / 100
	if score > 0 && full == 0 {
		full = 1
	}
	fill, empty := "█", "░"
	if !Unicode {
		fill, empty = "#", "-"
	}
	var b strings.Builder
	for i := 0; i < width; i++ {
		if i >= full {
			b.WriteString(Gray(empty))
			continue
		}
		pos := i * 100 / width
		switch {
		case pos < 40:
			b.WriteString(Red(fill))
		case pos < 60:
			b.WriteString(Orange(fill))
		case pos < 80:
			b.WriteString(Yellow(fill))
		default:
			b.WriteString(Green(fill))
		}
	}
	return b.String()
}

// Wrap splits text into lines no wider than w.
func WrapText(s string, w int) []string {
	if w < 20 {
		w = 20
	}
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		cur := ""
		for _, word := range words {
			if cur == "" {
				cur = word
			} else if utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(word) > w {
				lines = append(lines, cur)
				cur = word
			} else {
				cur += " " + word
			}
		}
		if cur != "" {
			lines = append(lines, cur)
		}
	}
	return lines
}

// SanitizeLine strips ANSI/OSC escape sequences and C0/DEL/C1 control
// characters so untrusted network banners, certificate fields, or source
// lines cannot spoof terminal output or break single-line fields.
func SanitizeLine(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			i++
			if i >= len(s) {
				break
			}
			switch s[i] {
			case '[': // CSI: ESC [ params intermediate final (0x40-0x7E)
				i++
				for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
			case ']': // OSC: ESC ] ... BEL or ST (ESC \)
				i++
				for i < len(s) {
					if s[i] == '\x07' {
						i++
						break
					}
					if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			default:
				i++
			}
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		i += sz
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// drop control characters
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Glyphs returns symbols, with ASCII fallbacks.
func Glyph(name string) string {
	if !Unicode {
		return map[string]string{"pass": "+", "fail": "x", "warn": "!", "info": "-", "arrow": "->", "bar": "|", "top": "+", "bot": "+", "dot": "*", "rule": "="}[name]
	}
	return map[string]string{"pass": "✔", "fail": "✘", "warn": "▲", "info": "·", "arrow": "→", "bar": "│", "top": "╭", "bot": "╰", "dot": "•", "rule": "━"}[name]
}
