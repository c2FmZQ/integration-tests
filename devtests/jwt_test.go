package integration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"testing"
)

// jwtHeader is the header of a JWT.
type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// verifyJWT checks the signature of token with the keys at jwksURL, and
// returns its header. It supports the algorithms that tlsproxy uses with
// elliptic curves: ES256, ES384, and EdDSA.
func verifyJWT(t *testing.T, token, jwksURL string) jwtHeader {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("Invalid JWT: %d parts", len(parts))
	}
	var hdr jwtHeader
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("JWT header: %v", err)
	}
	if err := json.Unmarshal(b, &hdr); err != nil {
		t.Fatalf("JWT header: %v", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("JWT signature: %v", err)
	}
	signed := []byte(parts[0] + "." + parts[1])

	key := jwksKey(t, jwksURL, hdr.Kid)
	var ok bool
	switch hdr.Alg {
	case "ES256", "ES384":
		pub, isEC := key.(*ecdsa.PublicKey)
		if !isEC {
			t.Fatalf("Key %s is a %T, want an ECDSA key for %s", hdr.Kid, key, hdr.Alg)
		}
		var digest []byte
		if hdr.Alg == "ES256" {
			h := sha256.Sum256(signed)
			digest = h[:]
		} else {
			h := sha512.Sum384(signed)
			digest = h[:]
		}
		// The signature is r || s, each the size of the curve.
		n := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*n {
			t.Fatalf("%s signature has %d bytes, want %d", hdr.Alg, len(sig), 2*n)
		}
		r := new(big.Int).SetBytes(sig[:n])
		s := new(big.Int).SetBytes(sig[n:])
		ok = ecdsa.Verify(pub, digest, r, s)
	case "EdDSA":
		pub, isEd := key.(ed25519.PublicKey)
		if !isEd {
			t.Fatalf("Key %s is a %T, want an Ed25519 key for %s", hdr.Kid, key, hdr.Alg)
		}
		ok = ed25519.Verify(pub, signed, sig)
	default:
		t.Fatalf("Unexpected JWT algorithm %q", hdr.Alg)
	}
	if !ok {
		t.Fatalf("Invalid %s signature with key %s", hdr.Alg, hdr.Kid)
	}
	t.Logf("Valid %s signature with key %s from %s", hdr.Alg, hdr.Kid, jwksURL)
	return hdr
}

// jwksKey returns the key with ID kid from the JWKS at jwksURL.
func jwksKey(t *testing.T, jwksURL, kid string) crypto.PublicKey {
	t.Helper()
	resp, err := http.Get(jwksURL)
	if err != nil {
		t.Fatalf("Get(%q): %v", jwksURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Get(%q): %s", jwksURL, resp.Status)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		t.Fatalf("JWKS %s: %v", jwksURL, err)
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("JWKS %s, key %s: %v", jwksURL, kid, err)
		}
		return b
	}
	for _, k := range jwks.Keys {
		if k.Kid != kid {
			continue
		}
		switch {
		case k.Kty == "EC" && (k.Crv == "P-256" || k.Crv == "P-384"):
			curve := elliptic.P256()
			if k.Crv == "P-384" {
				curve = elliptic.P384()
			}
			return &ecdsa.PublicKey{
				Curve: curve,
				X:     new(big.Int).SetBytes(decode(k.X)),
				Y:     new(big.Int).SetBytes(decode(k.Y)),
			}
		case k.Kty == "OKP" && k.Crv == "Ed25519":
			return ed25519.PublicKey(decode(k.X))
		default:
			t.Fatalf("JWKS %s, key %s: unsupported key type %s %s", jwksURL, kid, k.Kty, k.Crv)
		}
	}
	t.Fatalf("JWKS %s has no key %q", jwksURL, kid)
	return nil
}

// jwtIssuer returns the iss claim of token, without verifying it.
func jwtIssuer(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("Invalid JWT: %d parts", len(parts))
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("JWT claims: %v", err)
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(b, &claims); err != nil {
		t.Fatalf("JWT claims: %v", err)
	}
	if claims.Iss == "" {
		t.Fatal("JWT has no issuer")
	}
	return claims.Iss
}

// oidcDiscovery returns the issuer and the JWKS URL of the OpenID provider
// at baseURL, from its discovery document.
func oidcDiscovery(t *testing.T, baseURL string) (issuer, jwksURI string) {
	t.Helper()
	url := strings.TrimSuffix(baseURL, "/") + "/.well-known/openid-configuration"
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("Get(%q): %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Get(%q): %s", url, resp.Status)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("%s: %v", url, err)
	}
	if doc.Issuer == "" || doc.JWKSURI == "" {
		t.Fatalf("%s: issuer %q, jwks_uri %q", url, doc.Issuer, doc.JWKSURI)
	}
	return doc.Issuer, doc.JWKSURI
}
