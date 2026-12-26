// The go-jose adapter: jwt.ParseSigned with an algorithm allow-list, then claims checked against a
// JWK set. It only calls the library's public API.
package main

import (
	"encoding/json"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"twinsig-adapters/protocol"
)

// loadWhole is the usual way to read a JWKS.
func loadWhole(data json.RawMessage) error {
	return json.Unmarshal(data, &jose.JSONWebKeySet{})
}

// load reads the set as a whole. If the library refuses the whole set, it reads key by key and
// leaves out the keys that the library cannot read, as RFC 7517 section 5 advises. The refusal
// is reported separately by the load_jwks request.
func load(data json.RawMessage) (*jose.JSONWebKeySet, error) {
	keys := &jose.JSONWebKeySet{}
	if json.Unmarshal(data, keys) == nil {
		return keys, nil
	}
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	keys = &jose.JSONWebKeySet{}
	for _, entry := range raw.Keys {
		var key jose.JSONWebKey
		if key.UnmarshalJSON(entry) == nil {
			keys.Keys = append(keys.Keys, key)
		}
	}
	return keys, nil
}

func verify(request protocol.Request) error {
	keys, err := load(request.JWKS)
	if err != nil {
		return err
	}
	allowed := make([]jose.SignatureAlgorithm, len(request.Algorithms))
	for i, name := range request.Algorithms {
		allowed[i] = jose.SignatureAlgorithm(name)
	}
	token, err := jwt.ParseSigned(request.Token, allowed)
	if err != nil {
		return err
	}
	var claims jwt.Claims
	if err := token.Claims(keys, &claims); err != nil {
		return err
	}
	return claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      request.Issuer,
		AnyAudience: jwt.Audience{request.Audience},
		Time:        time.Now(),
	}, 0)
}

func main() {
	protocol.Main(protocol.Adapter{
		Name:       "go-jose",
		Modules:    []string{"github.com/go-jose/go-jose/v4"},
		Algorithms: []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"},
		Verify:     verify,
		LoadJWKS:   loadWhole,
	})
}
