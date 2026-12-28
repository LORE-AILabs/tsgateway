// Package glyph renders the shared application and notification area mark.
package glyph

import (
	"image"
	"image/color"
	"math"
)

var (
	Cyan = color.NRGBA{0x22, 0xd3, 0xee, 255}
	Amber = color.NRGBA{0xfb, 0xbf, 0x24, 255}
	Gray = color.NRGBA{0x94, 0xa3, 0xb8, 255}
	Red = color.NRGBA{0xf8, 0x71, 0x71, 255}
	slate = color.NRGBA{0x0f, 0x17, 0x2a, 255}
)

// Render supersamples a 32-unit drawing so the arch stays smooth at tray sizes.
func Render(size int, ink color.NRGBA) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const samples = 8
	scale := 32.0 / float64(size*samples)
	for y := range size {
		for x := range size {
			var covered, mark int
			for j := range samples {
				for i := range samples {
					u := (float64(x*samples+i)+0.5)*scale
					v := (float64(y*samples+j)+0.5)*scale
					if math.Hypot(max(0, math.Abs(u-16)-9), max(0, math.Abs(v-16)-9)) > 7 {
						continue
					}
					covered++
					if glyph(u,v) {
						mark++
					}
				}
			}
			if covered > 0 {
				mix := func(a,b byte) byte { return byte((int(a)*(covered-mark)+int(b)*mark)/covered) }
				img.SetNRGBA(x,y,color.NRGBA{mix(slate.R,ink.R), mix(slate.G,ink.G), mix(slate.B,ink.B), byte(255*covered/(samples*samples))})
			}
		}
	}
	return img
}

func glyph(x,y float64) bool {
	// Break the far post around the shaft to show the arrow crossing the gate.
	r := math.Hypot(x-12, min(0,y-13))
	arch := r >= 6 && r <= 9 && y <= 27 && (x < 12 || math.Abs(y-18) >= 3.5)
	shaft := x >= 10 && x <= 28 && math.Abs(y-18) <= 1.5
	head := math.Abs(x+math.Abs(y-18)-28) <= 2 && x >= 22.5 && math.Abs(y-18) <= 6
	return arch || shaft || head
}
