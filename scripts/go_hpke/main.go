// Independent HPKE oracle for FerroCrypto src/primitives/hpke.rs: Go's crypto/hpke (Go 1.26 or newer) opens what FerroTLS sealed (every KEM x KDF x AEAD
// FerroTLS implements) and seals to FerroTLS's public keys; FerroTLS then opens those. Driven by scripts/hpke_oracle_go.sh.
package main

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	info := []byte("oracle info")
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	bad := 0
	n := 0
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 8 || f[0] != "suite" {
			continue
		}
		id := func(s string) uint16 { v, _ := strconv.ParseUint(s, 16, 16); return uint16(v) }
		kem, err := hpke.NewKEM(id(f[1]))
		if err != nil {
			panic(err)
		}
		kdf, err := hpke.NewKDF(id(f[2]))
		if err != nil {
			panic(err)
		}
		aead, err := hpke.NewAEAD(id(f[3]))
		if err != nil {
			panic(err)
		}
		sk, err := kem.NewPrivateKey(h(f[4]))
		if err != nil {
			fmt.Fprintln(os.Stderr, "BAD private key", f[1:4], err)
			bad++
			continue
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), h(f[5])) {
			fmt.Fprintln(os.Stderr, "BAD public key", f[1:4])
			bad++
		}
		r, err := hpke.NewRecipient(h(f[6]), sk, kdf, aead, info)
		if err != nil {
			fmt.Fprintln(os.Stderr, "BAD recipient", f[1:4], err)
			bad++
			continue
		}
		// ciphertexts are given as one hex field "ct0,ct1,ct2"
		for i, ct := range strings.Split(f[7], ",") {
			pt, err := r.Open([]byte{byte(i), 9}, h(ct))
			want := bytes.Repeat([]byte{byte(i + 1)}, 20+7*i)
			if err != nil || !bytes.Equal(pt, want) {
				fmt.Fprintln(os.Stderr, "BAD open", f[1:4], i, err)
				bad++
			}
		}
		// the other direction: seal to FerroTLS's public key
		pk, err := kem.NewPublicKey(h(f[5]))
		if err != nil {
			panic(err)
		}
		enc, s, err := hpke.NewSender(pk, kdf, aead, info)
		if err != nil {
			panic(err)
		}
		var cts []string
		for i := 0; i < 3; i++ {
			ct, err := s.Seal([]byte{byte(i), 9}, bytes.Repeat([]byte{byte(i + 1)}, 20+7*i))
			if err != nil {
				panic(err)
			}
			cts = append(cts, hex.EncodeToString(ct))
		}
		fmt.Printf("go %s %s %s %s %s\n", f[1], f[2], f[3], hex.EncodeToString(enc), strings.Join(cts, ","))
		n++
	}
	fmt.Fprintf(os.Stderr, "go oracle: %d suites, %d problems\n", n, bad)
	if bad != 0 {
		os.Exit(1)
	}
}
