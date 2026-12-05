package auth

import (
	"os"
	"runtime/debug"
	"strings"
)

// tlsMLKEMDisabled reports whether the process runs with the GODEBUG setting
// tlsmlkem=0, which removes the post-quantum hybrids from crypto/tls's
// defaults (#865). It resolves the setting the way Go does: the GODEBUG
// environment variable overrides the defaults compiled into the binary (go.mod
// godebug lines, //go:debug directives), and within each the last occurrence
// wins.
func tlsMLKEMDisabled() bool {
	var compiled string
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "DefaultGODEBUG" {
				compiled = s.Value
			}
		}
	}
	return tlsMLKEMOff(os.Getenv("GODEBUG"), compiled)
}

// tlsMLKEMOff is tlsMLKEMDisabled with its inputs made explicit for tests.
func tlsMLKEMOff(env, compiled string) bool {
	if v, ok := godebugValue(env, "tlsmlkem"); ok {
		return v == "0"
	}
	v, ok := godebugValue(compiled, "tlsmlkem")
	return ok && v == "0"
}

// godebugValue returns the last value given to name in a comma-separated
// GODEBUG string.
func godebugValue(s, name string) (value string, ok bool) {
	for _, kv := range strings.Split(s, ",") {
		k, v, found := strings.Cut(strings.TrimSpace(kv), "=")
		if found && k == name {
			value, ok = v, true
		}
	}
	return value, ok
}
