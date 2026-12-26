// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// icon draws the application's icon, a chip with the light of the model in
// it, and writes it as each system wants it: icon.icns for macOS, icon.ico
// for Windows, and icon-N.png in the sizes Linux looks for.
//
//	go run ./deploy/console/icon OUT-DIR
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: icon OUT-DIR")
		os.Exit(2)
	}
	if err := write(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "icon:", err)
		os.Exit(1)
	}
}

// view is the square of the drawing a system shows. The drawing is 1024 units
// wide, with the margin macOS wants around an icon; the others have less.
type view struct{ from, side float64 }

var (
	macOS  = view{0, 1024}
	others = view{66, 906}
)

// The pictures an icon.icns holds, by the names macOS has for them.
var icnsSizes = []struct {
	name string
	size int
}{{"ic11", 32}, {"ic12", 64}, {"ic07", 128}, {"ic13", 256}, {"ic08", 256}, {"ic14", 512}, {"ic09", 512}, {"ic10", 1024}}

var (
	icoSizes   = []int{16, 20, 24, 32, 40, 48, 64, 256}
	linuxSizes = []int{16, 24, 32, 48, 64, 128, 256, 512}
)

// write puts every form of the icon in dir.
func write(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	icns, err := icnsFile()
	if err != nil {
		return err
	}
	ico, err := icoFile()
	if err != nil {
		return err
	}
	files := map[string][]byte{"icon.icns": icns, "icon.ico": ico}
	for _, n := range linuxSizes {
		if files[fmt.Sprintf("icon-%d.png", n)], err = picture(others, n); err != nil {
			return err
		}
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// icnsFile is a macOS icon: each picture after its name and its length, both
// of which that length counts.
func icnsFile() ([]byte, error) {
	var body bytes.Buffer
	for _, s := range icnsSizes {
		raw, err := picture(macOS, s.size)
		if err != nil {
			return nil, err
		}
		body.WriteString(s.name)
		body.Write(binary.BigEndian.AppendUint32(nil, uint32(len(raw)+8)))
		body.Write(raw)
	}
	return append(binary.BigEndian.AppendUint32([]byte("icns"), uint32(body.Len()+8)), body.Bytes()...), nil
}

// icoFile is a Windows icon: a table of its pictures, and the pictures.
func icoFile() ([]byte, error) {
	table, body := []byte{0, 0, 1, 0, byte(len(icoSizes)), 0}, []byte{}
	for _, n := range icoSizes {
		raw, err := picture(others, n)
		if err != nil {
			return nil, err
		}
		side := byte(n % 256) // 256 is written as 0
		table = append(table, side, side, 0, 0, 1, 0, 32, 0)
		table = binary.LittleEndian.AppendUint32(table, uint32(len(raw)))
		table = binary.LittleEndian.AppendUint32(table, uint32(6+16*len(icoSizes)+len(body)))
		body = append(body, raw...)
	}
	return append(table, body...), nil
}

// picture is that view of the drawing as a PNG, n pixels wide and high.
func picture(v view, n int) ([]byte, error) {
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	unit := v.side / float64(n)
	for y := range n {
		for x := range n {
			img.SetNRGBA(x, y, at(v.from+(float64(x)+0.5)*unit, v.from+(float64(y)+0.5)*unit, unit))
		}
	}
	var out bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ink is a colour, each part from 0 to 1.
type ink struct{ r, g, b, a float64 }

func rgb(r, g, b uint8, a float64) ink {
	return ink{float64(r) / 255, float64(g) / 255, float64(b) / 255, a}
}

// over is the colour of top laid on it, where top covers that much of the
// pixel.
func (c ink) over(top ink, covers float64) ink {
	a := top.a * covers
	out := a + c.a*(1-a)
	if out == 0 {
		return ink{}
	}
	mix := func(top, under float64) float64 { return (top*a + under*c.a*(1-a)) / out }
	return ink{mix(top.r, c.r), mix(top.g, c.g), mix(top.b, c.b), out}
}

// block is a square with round corners: its middle, half its side, and the
// radius of its corners.
type block struct{ middle, half, corner float64 }

// distance is how far a point is outside the block's edge; inside it is less
// than 0.
func (b block) distance(x, y float64) float64 {
	dx, dy := math.Abs(x-b.middle)-b.half+b.corner, math.Abs(y-b.middle)-b.half+b.corner
	return math.Hypot(max(dx, 0), max(dy, 0)) + min(max(dx, dy), 0) - b.corner
}

// stop is a colour of a light, that far from its middle.
type stop struct {
	at    float64
	color ink
}

// light is a round light: its middle, its radius, and its colours from there
// to its edge.
type light struct {
	x, y, radius float64
	stops        []stop
}

func (l light) color(x, y float64) ink {
	d := math.Hypot(x-l.x, y-l.y) / l.radius
	last := l.stops[0]
	for _, s := range l.stops[1:] {
		if d < s.at {
			t := max(0, (d-last.at)/(s.at-last.at))
			mix := func(a, b float64) float64 { return a + (b-a)*t }
			return ink{mix(last.color.r, s.color.r), mix(last.color.g, s.color.g), mix(last.color.b, s.color.b), mix(last.color.a, s.color.a)}
		}
		last = s
	}
	return last.color
}

// The drawing.
var (
	chip = block{512, 412, 188}
	core = block{512, 180, 96}

	shadow      = rgb(0, 0, 0, 0.42)
	shadowDrop  = 14.0
	shadowBlur  = 17.0
	chipLight   = light{350, 224, 860, []stop{{0, rgb(58, 58, 66, 1)}, {0.46, rgb(27, 27, 31, 1)}, {1, rgb(9, 9, 11, 1)}}}
	modelsGlow  = light{512, 512, 430, []stop{{0, rgb(41, 151, 255, 0.55)}, {1, rgb(41, 151, 255, 0)}}}
	modelsLight = light{512, 496, 262, []stop{{0, rgb(214, 238, 255, 1)}, {0.42, rgb(84, 176, 255, 1)}, {1, rgb(24, 119, 242, 1)}}}
	edge        = rgb(255, 255, 255, 0.12)
	edgeWidth   = 4.0
)

// at is the colour of the drawing at a point, for a pixel that many units wide.
func at(x, y, unit float64) color.NRGBA {
	// how much of the pixel lies on the inner side of an edge that far away
	covers := func(distance float64) float64 { return min(1, max(0, 0.5-distance/unit)) }
	outside := chip.distance(x, y)
	c := ink{}.over(shadow, math.Erfc(chip.distance(x, y-shadowDrop)/(shadowBlur*math.Sqrt2))/2)
	c = c.over(chipLight.color(x, y), covers(outside))
	c = c.over(modelsGlow.color(x, y), covers(outside))
	c = c.over(modelsLight.color(x, y), covers(core.distance(x, y)))
	c = c.over(edge, min(1, edgeWidth/unit)*covers(math.Abs(outside)-edgeWidth/2))
	part := func(v float64) uint8 { return uint8(math.Round(255 * v)) }
	return color.NRGBA{R: part(c.r), G: part(c.g), B: part(c.b), A: part(c.a)}
}
