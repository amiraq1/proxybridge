package main

import (
	"os"
)

func main() {
	code := Execute(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(int(code))
}
