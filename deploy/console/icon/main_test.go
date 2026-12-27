// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// drawn holds a picture to its size and to what it shows: nothing in its
// corner, the dark chip near its edge, the light of the model in its middle.
func drawn(t *testing.T, raw []byte, size int) {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(raw))
	require.NoError(t, err)
	require.Equal(t, size, img.Bounds().Dx())
	require.Equal(t, size, img.Bounds().Dy())
	at := func(x, y float64) color.NRGBA {
		return color.NRGBAModel.Convert(img.At(int(x*float64(size)), int(y*float64(size)))).(color.NRGBA)
	}
	require.Less(t, at(0, 0).A, uint8(8))
	chip, light := at(0.5, 0.84), at(0.5, 0.5)
	require.Equal(t, uint8(255), chip.A)
	require.Less(t, chip.B, uint8(90))
	require.Equal(t, uint8(255), light.A)
	require.Greater(t, light.B, uint8(240))
	require.Greater(t, light.B, light.R)
}

func TestWrite_AnIconForEachSystem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "icon")
	require.NoError(t, write(dir))
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return raw
	}
	for _, n := range linuxSizes {
		drawn(t, read(fmt.Sprintf("icon-%d.png", n)), n)
	}

	icns := read("icon.icns")
	require.Equal(t, "icns", string(icns[:4]))
	require.Equal(t, len(icns), int(binary.BigEndian.Uint32(icns[4:])))
	rest := icns[8:]
	for _, s := range icnsSizes {
		require.Equal(t, s.name, string(rest[:4]))
		n := binary.BigEndian.Uint32(rest[4:])
		drawn(t, rest[8:n], s.size)
		rest = rest[n:]
	}
	require.Empty(t, rest)

	ico := read("icon.ico")
	require.Equal(t, []byte{0, 0, 1, 0, byte(len(icoSizes)), 0}, ico[:6])
	end := 6 + 16*len(icoSizes)
	for i, n := range icoSizes {
		entry := ico[6+16*i:]
		require.Equal(t, []byte{byte(n), byte(n), 0, 0, 1, 0, 32, 0}, entry[:8])
		size, from := int(binary.LittleEndian.Uint32(entry[8:])), int(binary.LittleEndian.Uint32(entry[12:]))
		require.Equal(t, end, from)
		end = from + size
		drawn(t, ico[from:end], n)
	}
	require.Len(t, ico, end)

	require.Error(t, write(filepath.Join(dir, "icon.ico", "there")), "a file is in the way")
}
