// Run from the repository root with go run ./scripts/icon.
package main

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"log"
	"os"

	"github.com/LORE-AILabs/tsgateway/internal/glyph"
	"github.com/tc-hib/winres"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	check(os.MkdirAll("assets", 0755))
	var renders []image.Image
	var buf bytes.Buffer
	for _, size := range []int{16,20,24,32,48,64,128,256} {
		img := glyph.Render(size, glyph.Cyan)
		renders = append(renders, img)
		buf.Reset()
		check(png.Encode(&buf,img))
		check(os.WriteFile(fmt.Sprintf("assets/tsgateway-%d.png",size),buf.Bytes(),0644))
	}
	icon, err := winres.NewIconFromImages(renders)
	check(err)
	buf.Reset()
	check(icon.SaveICO(&buf))
	check(os.WriteFile("assets/tsgateway.ico",buf.Bytes(),0644))
	var resources winres.ResourceSet
	check(resources.SetIcon(winres.ID(1),icon))
	buf.Reset()
	check(resources.WriteObject(&buf,winres.ArchAMD64))
	check(os.WriteFile("cmd/tsgateway/icon_windows_amd64.syso",buf.Bytes(),0644))
}
