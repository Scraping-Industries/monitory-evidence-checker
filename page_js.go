package main

import (
	"encoding/json"
	"errors"
	"io"
	"syscall/js"
)

// blobFile reads the chosen file in slices, so large archives never have to fit in memory.
type blobFile struct {
	read js.Value
	size int64
}

func (b blobFile) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, errors.New("negative offset")
	}
	if offset >= b.size {
		return 0, io.EOF
	}
	end := min(offset+int64(len(p)), b.size)
	n := js.CopyBytesToGo(p, b.read.Invoke(float64(offset), float64(end)))
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func main() {
	js.Global().Set("monitoryVerify", js.FuncOf(func(_ js.Value, args []js.Value) any {
		file := blobFile{read: args[0], size: int64(args[1].Float())}
		encoded, err := json.Marshal(verifyFile(file, file.size))
		if err != nil {
			return ""
		}
		return string(encoded)
	}))
	select {}
}
