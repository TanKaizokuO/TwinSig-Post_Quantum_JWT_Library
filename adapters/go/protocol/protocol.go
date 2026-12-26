// Package protocol is the JSON-lines contract between attacks/matrix.py and a Go adapter.
//
// One request per line on stdin, one {id, outcome, detail} per line on stdout. An error from the
// library is "reject" and a panic is "crash". A crash is never a rejection.
package protocol

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
)

// Request is one token to verify, or (op "load_jwks") a key set to load as a whole.
type Request struct {
	ID         string          `json:"id"`
	Op         string          `json:"op"`
	Token      string          `json:"token"`
	JWKS       json.RawMessage `json:"jwks"`
	Issuer     string          `json:"issuer"`
	Audience   string          `json:"audience"`
	Algorithms []string        `json:"algorithms"`
}

type answer struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail"`
}

// Adapter is what a library's program provides.
type Adapter struct {
	Name       string
	Modules    []string // Go module paths, the library first, for the versions actually built in
	Algorithms []string
	Verify     func(Request) error
	LoadJWKS   func(json.RawMessage) error
	Sign       func() (any, error) // optional: tokens signed by this library, for interop
}

// versions is like "v1.2.3", followed by " + module v4.5.6" for every further module.
func versions(modules []string) string {
	built := map[string]string{}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			built[dependency.Path] = dependency.Version
		}
	}
	found := []string{}
	for i, module := range modules {
		text := built[module]
		if text == "" {
			text = "unknown"
		}
		if i > 0 {
			text = module + " " + text
		}
		found = append(found, text)
	}
	return strings.Join(found, " + ")
}

func run(adapter Adapter, request Request) (result answer) {
	result = answer{ID: request.ID, Outcome: "accept"}
	defer func() {
		if value := recover(); value != nil {
			result.Outcome, result.Detail = "crash", fmt.Sprint("panic: ", value)
		}
	}()
	var err error
	if request.Op == "load_jwks" {
		err = adapter.LoadJWKS(request.JWKS)
	} else {
		err = adapter.Verify(request)
	}
	if err != nil {
		result.Outcome, result.Detail = "reject", err.Error()
	}
	return result
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(2)
}

// Main handles --info, --sign, or the request lines on stdin.
func Main(adapter Adapter) {
	output := json.NewEncoder(os.Stdout)
	if len(os.Args) > 1 {
		var value any
		switch os.Args[1] {
		case "--info":
			value = map[string]any{
				"library":    adapter.Name,
				"version":    versions(adapter.Modules),
				"runtime":    runtime.Version(),
				"algorithms": adapter.Algorithms,
			}
		case "--sign":
			if adapter.Sign == nil {
				fail(fmt.Errorf("%s: signing is not supported", adapter.Name))
			}
			signed, err := adapter.Sign()
			if err != nil {
				fail(err)
			}
			value = signed
		default:
			fail(fmt.Errorf("unknown argument %q", os.Args[1]))
		}
		if err := output.Encode(value); err != nil {
			fail(err)
		}
		return
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(nil, 4<<20)
	for input.Scan() {
		var request Request
		if err := json.Unmarshal(input.Bytes(), &request); err != nil {
			fail(err)
		}
		if err := output.Encode(run(adapter, request)); err != nil {
			fail(err)
		}
	}
	if err := input.Err(); err != nil {
		fail(err)
	}
}
