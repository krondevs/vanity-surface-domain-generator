package main

import (
	"crypto/sha256"
	"encoding/base32"
)

const surfaceSuffix = ".surface"

const base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// encodeID writes the Surface id (lowercase base32 of the first 10 bytes of
// sum) into a fixed-size array, avoiding a string allocation per candidate.
func encodeID(sum *[sha256.Size]byte) [16]byte {
	const alphabet = base32Alphabet

	var out [16]byte
	var acc uint32
	var bits uint
	j := 0
	for _, b := range sum[:10] {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = alphabet[(acc>>bits)&31]
			j++
		}
	}
	return out
}

func deriveID(pub []byte) string {
	sum := sha256.Sum256(pub)
	id := encodeID(&sum)
	return string(id[:])
}

func deriveName(pub []byte) string {
	return deriveID(pub) + surfaceSuffix
}
