package main

import (
	"fmt"
	"image/color"
	"io"
	"os"

	"charm.land/fang/v2"
	"charm.land/lipgloss/v2"
)

type palette struct {
	text    color.Color
	muted   color.Color
	proof   color.Color
	success color.Color
	warning color.Color
	failure color.Color
}

func newPalette(ld lipgloss.LightDarkFunc) palette {
	return palette{
		text:    ld(lipgloss.Color("#0B0B0C"), lipgloss.Color("#EDEDED")),
		muted:   ld(lipgloss.Color("#5F6268"), lipgloss.Color("#8C8F94")),
		proof:   ld(lipgloss.Color("#A86A12"), lipgloss.Color("#FFB547")),
		success: ld(lipgloss.Color("#0A7D0A"), lipgloss.Color("#0CA30C")),
		warning: ld(lipgloss.Color("#B85C00"), lipgloss.Color("#F0703F")),
		failure: ld(lipgloss.Color("#C2185B"), lipgloss.Color("#C62A47")),
	}
}

func terminalPalette(out io.Writer) palette {
	isDark := true
	if f, ok := out.(*os.File); ok && isTerminal(f) {
		isDark = lipgloss.HasDarkBackground(os.Stdin, f)
	}
	return newPalette(lipgloss.LightDark(isDark))
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

type ui struct {
	out io.Writer
	p   palette
}

func newUI(out io.Writer) ui {
	return ui{out: out, p: terminalPalette(out)}
}

func (u ui) style(c color.Color) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(c)
}

func (u ui) println(s string) {
	_, _ = lipgloss.Fprintln(u.out, s)
}

func (u ui) ok(format string, args ...any) {
	u.println(u.style(u.p.success).Render("✓") + " " + fmt.Sprintf(format, args...))
}

func (u ui) warn(format string, args ...any) {
	u.println(u.style(u.p.warning).Render("!") + " " + fmt.Sprintf(format, args...))
}

func (u ui) fail(format string, args ...any) {
	u.println(u.style(u.p.failure).Render("✗") + " " + fmt.Sprintf(format, args...))
}

func (u ui) muted(s string) string {
	return u.style(u.p.muted).Render(s)
}

func (u ui) proof(s string) string {
	return u.style(u.p.proof).Render(s)
}

func colorScheme(ld lipgloss.LightDarkFunc) fang.ColorScheme {
	p := newPalette(ld)
	return fang.ColorScheme{
		Base:           p.text,
		Title:          p.text,
		Description:    p.text,
		Codeblock:      ld(lipgloss.Color("#F4F4F5"), lipgloss.Color("#1C1C1F")),
		Program:        p.text,
		DimmedArgument: p.muted,
		Comment:        p.muted,
		Flag:           p.text,
		FlagDefault:    p.muted,
		Command:        p.text,
		QuotedString:   p.muted,
		Argument:       p.text,
		Help:           p.muted,
		Dash:           p.muted,
		ErrorHeader:    [2]color.Color{p.text, p.failure},
		ErrorDetails:   p.failure,
	}
}
