// commonpw builds the list of common passwords Caddy Sentinel refuses
// (panel/internal/pwcheck/common.bin): the first 8 bytes of the SHA-256 of
// each lower-cased password, sorted, big-endian. Only passwords of 10 to 72
// bytes are kept – shorter ones are refused anyway.
//
// Sources (SecLists, MIT licence, https://github.com/danielmiessler/SecLists,
// Passwords/Common-Credentials):
//
//	100k-most-used-passwords-NCSC.txt, Pwdb_top-1000000.txt,
//	xato-net-10-million-passwords-1000000.txt,
//	Language-Specific/German_common-password-list-top-100000.txt,
//	Language-Specific/German_Pwdb_common-password-list-top-150.txt
//
//	go run . -out ../../panel/internal/pwcheck/common.bin file...
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
)

func main() {
	out := flag.String("out", "common.bin", "output file")
	flag.Parse()
	seen := map[uint64]bool{}
	for _, path := range flag.Args() {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<16), 1<<16)
		for sc.Scan() {
			pw := strings.ToLower(strings.TrimRight(sc.Text(), "\r"))
			if len(pw) < 10 || len(pw) > 72 {
				continue
			}
			h := sha256.Sum256([]byte(pw))
			seen[binary.BigEndian.Uint64(h[:8])] = true
		}
		f.Close()
	}
	keys := make([]uint64, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	buf := make([]byte, 8*len(keys))
	for i, k := range keys {
		binary.BigEndian.PutUint64(buf[i*8:], k)
	}
	if err := os.WriteFile(*out, buf, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d passwords\n", len(keys))
}
