//go:build nsgotui

package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/core"
)

const inTerminal = true

// A cell is 8 by 16 points. Heights, gaps and line heights stay multiples of
// a row, or borders and neighbouring buttons would be drawn over the text.
const (
	edge       = "border-slate-600"
	pageBack   = "bg-slate-950"
	pageLayout = "px-2"
	cardLayout = "p-[15px] gap-4 border " + edge
	barLayout  = "flex-row items-center gap-2 px-2 bg-slate-800"
	stackTight = ""
	stackField = ""
	stackLoose = "gap-4"
	outdent    = ""                      // lines a quiet button's label up with the page edge
	twoLines   = "flex-row items-start " // rows beside a name with a second line

	heading   = "text-base leading-4 font-bold text-slate-100"
	titleText = "text-base leading-4 font-bold text-slate-100"
	bodyText  = "text-base leading-4 text-slate-200"
	noteText  = "text-base leading-4 text-slate-400"
	valueText = "text-base leading-4 text-slate-200"

	inputLook  = "h-4 px-2 bg-slate-700 text-base leading-4 text-slate-100"
	pickerLook = "max-h-40 bg-slate-800"
	pickerRow  = "flex-row items-center gap-2 px-2 h-4"

	buttonLayout  = "h-4 px-2 flex-row items-center justify-center "
	buttonFont    = "text-base leading-4 "
	primaryLook   = "bg-blue-700"
	primaryInk    = "font-bold text-white"
	secondaryLook = "bg-slate-700"
	secondaryInk  = "text-slate-100"
	dangerLook    = "bg-rose-900"
	dangerInk     = "text-rose-100"
	quietLook     = "bg-slate-800"
	quietInk      = "text-blue-300"

	segmentGroup = "flex-row bg-slate-800"
	segmentItem  = "h-4 px-2 items-center justify-center "
	segmentOn    = "bg-blue-700"
	segmentOff   = ""

	badgeLayout = "px-2 "
	badgeFont   = "text-base leading-4 font-bold "
)

// Terminals have no vector icons. Every icon here sits beside its label.
func glyph(*core.SVG, string) core.Node { return nil }

func statusDot(tone func() string) core.Node {
	return core.Text{Content: "●", ClassFunc: func() string {
		return "text-base leading-4 " + strings.Replace(tone(), "bg-", "text-", 1)
	}}
}

func routeTile(style func() routeStyle) core.Node {
	return core.Text{Content: "●", ClassFunc: func() string { return "text-base leading-4 " + style().ink }}
}

func appMark() core.Node { return nil }

// The gap between rows already separates groups.
func divider() core.Node { return nil }
