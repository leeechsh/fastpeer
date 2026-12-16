//go:build !nsgotui

package main

import "github.com/nsgo-dev/nsgo/core"

const inTerminal = false

const (
	edge       = "border-slate-200 dark:border-slate-700"
	pageBack   = "bg-slate-100 dark:bg-slate-950"
	pageLayout = "p-4 gap-3"
	cardLayout = "p-4 gap-3 rounded-xl border bg-white dark:bg-slate-900 " + edge
	barLayout  = "flex-row items-center gap-2 px-4 py-3 border-t bg-white dark:bg-slate-900 " + edge
	stackTight = "gap-1"
	stackField = "gap-1.5"
	stackLoose = "gap-3"
	outdent    = "-ml-3"                  // lines a quiet button's label up with the page edge
	twoLines   = "flex-row items-center " // rows beside a name with a second line

	heading   = "text-lg font-semibold text-slate-900 dark:text-slate-100"
	titleText = "text-sm font-semibold text-slate-900 dark:text-slate-100"
	bodyText  = "text-[13px] text-slate-700 dark:text-slate-200"
	noteText  = "text-xs text-slate-500 dark:text-slate-400"
	valueText = "text-xs text-slate-700 dark:text-slate-200"

	inputLook  = "h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-950 text-sm text-slate-900 dark:text-slate-100"
	pickerLook = "max-h-44 rounded-lg border " + edge
	pickerRow  = "flex-row items-center gap-2 px-3 h-9 hover:bg-slate-100 dark:hover:bg-slate-800"

	buttonLayout  = "h-8 px-3 rounded-lg flex-row items-center justify-center gap-1.5 "
	buttonFont    = "text-[13px] font-medium "
	primaryLook   = "bg-blue-600 hover:bg-blue-700"
	primaryInk    = "text-white"
	secondaryLook = "border bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 " + edge
	secondaryInk  = "text-slate-700 dark:text-slate-200"
	dangerLook    = "border border-rose-200 dark:border-rose-900 bg-white dark:bg-slate-900 hover:bg-rose-50 dark:hover:bg-rose-950"
	dangerInk     = "text-rose-700 dark:text-rose-300"
	quietLook     = "hover:bg-blue-50 dark:hover:bg-blue-950"
	quietInk      = "text-blue-700 dark:text-blue-300"

	segmentGroup = "flex-row p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800"
	segmentItem  = "h-8 px-3 rounded-md items-center justify-center "
	segmentOn    = "bg-white dark:bg-slate-600"
	segmentOff   = ""

	badgeLayout = "rounded px-1.5 py-0.5 "
	badgeFont   = "text-xs font-semibold "
)

func glyph(svg *core.SVG, class string) core.Node { return core.Icon{SVG: svg, Class: class} }

// statusDot takes a background class so its colour follows the state.
func statusDot(tone func() string) core.Node {
	return core.View{ClassFunc: func() string { return "size-2 rounded-full " + tone() }}
}

func routeTile(style func() routeStyle) core.Node {
	return core.View{ClassFunc: func() string {
		return "size-8 rounded-lg items-center justify-center " + style().tile + " " + style().ink
	}, Children: []core.Node{
		core.Icon{SVGFunc: func() *core.SVG { return style().icon }, Class: "size-4"},
	}}
}

func appMark() core.Node {
	return core.Image{Source: core.ImageSource{Data: icoPNG(appICO, 64)}, Class: "size-8", ResizeMode: core.Contain}
}

func divider() core.Node { return core.View{Class: "h-px bg-slate-100 dark:bg-slate-800"} }
