//go:build !testloopback

package main

// allowLoopbackInBuild is false for every shipped binary: MCP callers and operators
// cannot enable loopback/RFC1918 egress unless the binary was built for testing.
const allowLoopbackInBuild = false
