//go:build windows

package tray

import (
	"bytes"
	"image/color"
	"image/png"
	"unsafe"

	"github.com/LORE-AILabs/tsgateway/internal/glyph"
)

var (
	procCreateIconFromResourceEx = modUser32Tray.NewProc("CreateIconFromResourceEx")
	procDestroyIcon              = modUser32Tray.NewProc("DestroyIcon")
	procLoadIconW                = modUser32Tray.NewProc("LoadIconW")
)

func buildIcons() iconSet {
	return iconSet{
		cyan:  makeGlyphIcon(glyph.Cyan),
		amber: makeGlyphIcon(glyph.Amber),
		red:   makeGlyphIcon(glyph.Red),
		gray:  makeGlyphIcon(glyph.Gray),
	}
}

func (s iconSet) destroy() {
	for _, h := range []uintptr{s.cyan, s.amber, s.red, s.gray} {
		if h != 0 {
			_, _, _ = procDestroyIcon.Call(h)
		}
	}
}

func makeGlyphIcon(ink color.NRGBA) uintptr {
	const size = 32
	img := glyph.Render(size, ink)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return fallbackIcon()
	}
	raw := buf.Bytes()
	h, _, _ := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		1,          // fIcon = TRUE
		0x00030000, // version
		size,
		size,
		0,
	)
	if h == 0 {
		return fallbackIcon()
	}
	return h
}

func fallbackIcon() uintptr {
	h, _, _ := procLoadIconW.Call(0, 32512) // IDI_APPLICATION
	return h
}
