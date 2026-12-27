//go:build !js

package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func verifyPath(path string) result {
	file, err := os.Open(path)
	if err == nil {
		defer file.Close()
		if info, statErr := file.Stat(); statErr == nil {
			return verifyFile(file, info.Size())
		}
	}
	out := result{Valid: false}
	add(&out, "File", "fail", "The evidence file could not be opened")
	return out
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: monitory-verifier <evidence file>")
		os.Exit(2)
	}
	out := verifyPath(os.Args[1])
	_ = json.NewEncoder(os.Stdout).Encode(out)
	if !out.Valid {
		os.Exit(1)
	}
}
