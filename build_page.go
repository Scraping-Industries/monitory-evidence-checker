//go:build ignore

// Builds dist/monitory-evidence-checker.html: the page, its logo and the verifier
// compiled to WebAssembly, in one file. Run with: go run build_page.go
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func main() {
	if err := os.MkdirAll("dist", 0o755); err != nil {
		log.Fatal(err)
	}
	wasm := filepath.Join("dist", "verifier.wasm")
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", wasm, ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		log.Fatal(err)
	}
	defer os.Remove(wasm)

	var packed bytes.Buffer
	writer := must(gzip.NewWriterLevel(&packed, gzip.BestCompression))
	must(writer.Write(must(os.ReadFile(wasm))))
	if err := writer.Close(); err != nil {
		log.Fatal(err)
	}
	goroot := strings.TrimSpace(string(must(exec.Command("go", "env", "GOROOT").Output())))
	runtime := must(os.ReadFile(filepath.Join(goroot, "lib", "wasm", "wasm_exec.js")))
	logo := must(os.ReadFile("web/logo.svg"))

	page := string(must(os.ReadFile("web/index.html")))
	for placeholder, content := range map[string]string{
		"{{LOGO}}":    "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(logo),
		"{{RUNTIME}}": string(runtime),
		"{{ENGINE}}":  base64.StdEncoding.EncodeToString(packed.Bytes()),
	} {
		if !strings.Contains(page, placeholder) {
			log.Fatalf("web/index.html has no %s", placeholder)
		}
		page = strings.ReplaceAll(page, placeholder, content)
	}
	if err := os.WriteFile("dist/monitory-evidence-checker.html", []byte(page), 0o644); err != nil {
		log.Fatal(err)
	}
}
