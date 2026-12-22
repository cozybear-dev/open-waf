// Command names makes the small model with which openwaf tells from a field's
// name what the field should hold.
//
//	names extract openapi-directory.tar.gz labels.tsv.gz
//	names train labels.tsv.gz internal/names/model.bin
//	names test labels.tsv.gz internal/names/model.bin internal/names/testdata/web.tsv
//
// The archive is the OpenAPI Directory of APIs.guru, which is in the public
// domain (CC0). See README.md next to this file.
package main

import (
	"fmt"
	"os"
)

func main() {
	args := os.Args[1:]
	run := map[string]func([]string) error{"extract": extract, "train": train, "test": test}
	if len(args) < 3 || run[args[0]] == nil {
		fmt.Fprintln(os.Stderr, "use: names extract|train|test <files>")
		os.Exit(2)
	}
	if err := run[args[0]](args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "names:", err)
		os.Exit(1)
	}
}
