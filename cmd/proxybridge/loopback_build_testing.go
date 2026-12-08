//go:build testloopback

package main

// allowLoopbackInBuild is true only for binaries built with -tags testloopback, which
// the repository's own integration tests and local harnesses use.
const allowLoopbackInBuild = true
