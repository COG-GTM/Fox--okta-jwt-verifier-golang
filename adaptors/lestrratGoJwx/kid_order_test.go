package lestrratGoJwx

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRS256(t *testing.T, key *rsa.PrivateKey, header, claims string) string {
	in := b64url([]byte(header)) + "." + b64url([]byte(claims))
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64url(sig)
}

func jwksServer(t *testing.T, keys []*rsa.PrivateKey) *httptest.Server {
	var set []map[string]string
	for i, k := range keys {
		set = append(set, map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": fmt.Sprintf("k%d", i+1),
			"n": b64url(k.N.Bytes()), "e": b64url(big.NewInt(int64(k.E)).Bytes())})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"keys": set})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDecodeTriesEveryKeyWhateverTheKid(t *testing.T) {
	keys := make([]*rsa.PrivateKey, 3)
	for i := range keys {
		keys[i], _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := jwksServer(t, keys)
	claims := `{"sub":"x"}`

	cases := []struct {
		name  string
		key   *rsa.PrivateKey
		kid   string
		valid bool
	}{
		{"kid of first key", keys[0], "k1", true},
		{"kid of last key", keys[2], "k3", true},
		{"wrong kid still verified by the signing key", keys[2], "k1", true},
		{"unknown kid", keys[1], "nope", true},
		{"no kid", keys[1], "", true},
		{"key not in set", other, "k2", false},
	}
	for _, c := range cases {
		hdr := `{"alg":"RS256"}`
		if c.kid != "" {
			hdr = `{"alg":"RS256","kid":"` + c.kid + `"}`
		}
		got, err := LestrratGoJwx{}.Decode(signRS256(t, c.key, hdr, claims), srv.URL)
		if c.valid && (err != nil || got.(map[string]interface{})["sub"] != "x") {
			t.Errorf("%s: got %v, %v", c.name, got, err)
		}
		if !c.valid && err == nil {
			t.Errorf("%s: expected verification error", c.name)
		}
	}
}

func TestHeaderKidOfMalformedTokens(t *testing.T) {
	for _, jwt := range []string{"", ".", "abc", "!!!.x.y", b64url([]byte("not json")) + ".x.y"} {
		if kid := headerKid(jwt); kid != "" {
			t.Errorf("headerKid(%q) = %q", jwt, kid)
		}
	}
}
