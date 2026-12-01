/*******************************************************************************
 * Copyright 2018 Okta, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 ******************************************************************************/

package lestrratGoJwx

import (
	"encoding/base64"
	"encoding/json"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/lestrrat-go/jwx/jws"
	"github.com/okta/okta-jwt-verifier-golang/adaptors"
	"github.com/patrickmn/go-cache"
	"strings"
	"sync"
	"time"
)

var jwkSetCache *cache.Cache = cache.New(5*time.Minute, 10*time.Minute)
var jwkSetMu = &sync.Mutex{}

func getJwkSet(jwkUri string) (*jwk.Set, error) {
	jwkSetMu.Lock()
	defer jwkSetMu.Unlock()

	if x, found := jwkSetCache.Get(jwkUri); found {
		return x.(*jwk.Set), nil
	}

	jwkSet, err := jwk.FetchHTTP(jwkUri)

	if err != nil {
		return nil, err
	}

	jwkSetCache.SetDefault(jwkUri, jwkSet)

	return jwkSet, nil
}

type LestrratGoJwx struct {
	JWKSet jwk.Set
}

func (lgj LestrratGoJwx) New() adaptors.Adaptor {
	return lgj
}

func (lgj LestrratGoJwx) GetKey(jwkUri string) {
	return
}

func (lgj LestrratGoJwx) Decode(jwt string, jwkUri string) (interface{}, error) {
	jwkSet, err := getJwkSet(jwkUri)

	if err != nil {
		return nil, err
	}

	token, err := jws.VerifyWithJWKSet([]byte(jwt), keysForKid(jwkSet, jwt), nil)

	if err != nil {
		return nil, err
	}

	var claims interface{}

	json.Unmarshal(token, &claims)

	return claims, nil

}

func headerKid(jwt string) string {
	i := strings.IndexByte(jwt, '.')
	if i <= 0 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(jwt[:i], "="))
	if err != nil {
		return ""
	}
	var header struct {
		Kid string `json:"kid"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return ""
	}
	return header.Kid
}

// keysForKid returns the set with the keys whose kid matches the token header
// first, so a token is verified against its own key before the others. The
// keys tried are the same as for the original set; only their order changes.
func keysForKid(set *jwk.Set, jwt string) *jwk.Set {
	if len(set.Keys) < 2 {
		return set
	}
	kid := headerKid(jwt)
	if kid == "" || set.Keys[0].KeyID() == kid {
		return set
	}
	ordered := make([]jwk.Key, 0, len(set.Keys))
	for _, k := range set.Keys {
		if k.KeyID() == kid {
			ordered = append(ordered, k)
		}
	}
	if len(ordered) == 0 {
		return set
	}
	for _, k := range set.Keys {
		if k.KeyID() != kid {
			ordered = append(ordered, k)
		}
	}
	return &jwk.Set{Keys: ordered}
}
