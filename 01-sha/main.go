package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"math/bits"
	"strings"
)

func main() {
	// 1. Direct hashing: sha256.Sum256 always returns a fixed [32]byte array (256 bits),
	// regardless of input size. Azure Key Vault's Sign API (*256 algorithms) takes these
	// 32 digest bytes—never the raw message.
	message := "action=approve;record=42;version=0"
	digest := sha256.Sum256([]byte(message))

	fmt.Println("1) Fixed 32-byte SHA-256 digest")
	fmt.Printf("   Message (%d bytes) : %q\n", len(message), message)
	fmt.Printf("   Digest  (%d bytes) : %x\n\n", len(digest), digest)

	// 2. Streaming hashing: sha256.New() implements io.Writer, letting you hash large
	// files or network streams in chunks without loading everything into memory.
	hasher := sha256.New()
	if _, err := io.Copy(hasher, strings.NewReader(message)); err != nil {
		log.Fatal(err)
	}
	streamDigest := hasher.Sum(nil)

	fmt.Println("2) Streaming via io.Writer")
	fmt.Printf("   Stream digest      : %x\n", streamDigest)
	fmt.Printf("   Matches Sum256?    : %v\n\n", bytes.Equal(streamDigest, digest[:]))

	// 3. Avalanche effect: '0' (0x30) vs '1' (0x31) differs by a single bit,
	// yet roughly half (~50%) of the 256 output bits flip.
	tampered := "action=approve;record=42;version=1"
	tamperedDigest := sha256.Sum256([]byte(tampered))
	flipped := countFlippedBits(digest[:], tamperedDigest[:])

	fmt.Println("3) Avalanche effect (1-bit input change)")
	fmt.Printf("   Tampered message   : %q\n", tampered)
	fmt.Printf("   Tampered digest    : %x\n", tamperedDigest)
	fmt.Printf("   Bits flipped       : %d / 256 (%.1f%%)\n", flipped, float64(flipped)/256*100)
}

func countFlippedBits(a, b []byte) int {
	flipped := 0
	for i := range a {
		flipped += bits.OnesCount8(a[i] ^ b[i])
	}
	return flipped
}
