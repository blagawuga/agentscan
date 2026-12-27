// Package ansi colours terminal output.
package ansi

// Painter wraps text in colour codes, or returns it unchanged when On is false.
type Painter struct{ On bool }

func (p Painter) paint(code, s string) string {
	if !p.On {
		return s
	}
	return code + s + "\x1b[0m"
}

func (p Painter) Red(s string) string    { return p.paint("\x1b[31m", s) }
func (p Painter) Yellow(s string) string { return p.paint("\x1b[33m", s) }
func (p Painter) Green(s string) string  { return p.paint("\x1b[32m", s) }
func (p Painter) Cyan(s string) string   { return p.paint("\x1b[36m", s) }
func (p Painter) Bold(s string) string   { return p.paint("\x1b[1m", s) }
func (p Painter) Dim(s string) string    { return p.paint("\x1b[2m", s) }
