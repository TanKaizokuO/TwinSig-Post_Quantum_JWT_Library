// The jwx adapter, with the compsig module for composite algorithms: jwt.Parse with a key set.
//
// jwt.Parse has no algorithm list of its own; a key is used only under its own "alg". So the
// allow-list is applied by trusting only the keys whose "alg" the application allows.
package main

import (
	"encoding/json"
	"slices"
	"time"

	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"twinsig-adapters/protocol"
)

const (
	issuer   = "https://issuer.example"
	audience = "api"
)

func composites() []jwa.SignatureAlgorithm {
	return []jwa.SignatureAlgorithm{
		compsig.MLDSA44ES256(),
		compsig.MLDSA65ES256(),
		compsig.MLDSA65ES384(),
		compsig.MLDSA87ES384(),
		compsig.MLDSA44Ed25519(),
	}
}

func loadWhole(data json.RawMessage) error {
	_, err := jwk.Parse(data)
	return err
}

func allowedKeys(data json.RawMessage, allowed []string) (jwk.Set, error) {
	set, err := jwk.Parse(data)
	if err != nil {
		return nil, err
	}
	trusted := jwk.NewSet()
	for i := range set.Len() {
		key, ok := set.Key(i)
		if !ok {
			break
		}
		if alg, ok := key.Algorithm(); ok && slices.Contains(allowed, alg.String()) {
			if err := trusted.AddKey(key); err != nil {
				return nil, err
			}
		}
	}
	return trusted, nil
}

func verify(request protocol.Request) error {
	keys, err := allowedKeys(request.JWKS, request.Algorithms)
	if err != nil {
		return err
	}
	_, err = jwt.Parse([]byte(request.Token),
		jwt.WithKeySet(keys),
		jwt.WithIssuer(request.Issuer),
		jwt.WithAudience(request.Audience),
	)
	return err
}

// Signed is a token this library signed and the public key to verify it with.
type Signed struct {
	Alg   string  `json:"alg"`
	Token string  `json:"token"`
	JWK   jwk.Key `json:"jwk"`
}

// sign makes one token per composite algorithm with fresh keys. No private key leaves the process.
func sign() (any, error) {
	signed := []Signed{}
	for _, alg := range composites() {
		raw, err := compsig.GenerateKey(alg)
		if err != nil {
			return nil, err
		}
		private, err := jwk.Import[jwk.Key](raw)
		if err != nil {
			return nil, err
		}
		kid := "jwx-" + alg.String()
		if err := private.Set(jwk.KeyIDKey, kid); err != nil {
			return nil, err
		}
		public, err := private.PublicKey()
		if err != nil {
			return nil, err
		}
		token, err := jwt.NewBuilder().
			Issuer(issuer).
			Audience([]string{audience}).
			Expiration(time.Now().Add(time.Hour)).
			Subject("alice").
			Build()
		if err != nil {
			return nil, err
		}
		compact, err := jwt.Sign(token, jwt.WithKey(alg, private))
		if err != nil {
			return nil, err
		}
		signed = append(signed, Signed{alg.String(), string(compact), public})
	}
	return signed, nil
}

func main() {
	algorithms := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"}
	for _, alg := range composites() {
		algorithms = append(algorithms, alg.String())
	}
	protocol.Main(protocol.Adapter{
		Name:       "jwx with compsig",
		Modules:    []string{"github.com/lestrrat-go/jwx/v4", "github.com/jwx-go/compsig/v4"},
		Algorithms: algorithms,
		Verify:     verify,
		LoadJWKS:   loadWhole,
		Sign:       sign,
	})
}
