package fakegoogle

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Server struct {
	server   *httptest.Server
	privKey  *rsa.PrivateKey
	keyID    string
	clientID string

	mu    sync.Mutex
	codes map[string]UserClaims
}

type UserClaims struct {
	Sub   string
	Email string
	Name  string
}

func NewServer(clientID string) (*Server, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	s := &Server{
		privKey:  privKey,
		keyID:    "test-key-1",
		clientID: clientID,
		codes:    make(map[string]UserClaims),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", s.handleOpenIDConfig)
	mux.HandleFunc("GET /jwks", s.handleJWKS)
	mux.HandleFunc("GET /auth", s.handleAuth)
	mux.HandleFunc("POST /token", s.handleToken)

	s.server = httptest.NewServer(mux)
	return s, nil
}

func (s *Server) URL() string {
	return s.server.URL
}

func (s *Server) Close() {
	s.server.Close()
}

func (s *Server) SetNextUser(code string, u UserClaims) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[code] = u
}

func (s *Server) handleOpenIDConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                s.server.URL,
		"authorization_endpoint":                s.server.URL + "/auth",
		"token_endpoint":                        s.server.URL + "/token",
		"jwks_uri":                              s.server.URL + "/jwks",
		"response_types_supported":              []string{"code", "token", "id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	pub := s.privKey.PublicKey
	nBase64 := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eBase64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": s.keyID,
				"n":   nBase64,
				"e":   eBase64,
			},
		},
	})
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	redirectURI := r.URL.Query().Get("redirect_uri")
	state := r.URL.Query().Get("state")

	code := "fake-auth-code-123"
	s.mu.Lock()
	if _, ok := s.codes[code]; !ok {
		s.codes[code] = UserClaims{
			Sub:   "google-sub-alice",
			Email: "alice@example.com",
			Name:  "Alice Example",
		}
	}
	s.mu.Unlock()

	sep := "?"
	for _, c := range redirectURI {
		if c == '?' {
			sep = "&"
			break
		}
	}
	target := fmt.Sprintf("%s%scode=%s&state=%s", redirectURI, sep, code, state)
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	code := r.Form.Get("code")

	s.mu.Lock()
	user, ok := s.codes[code]
	delete(s.codes, code)
	s.mu.Unlock()

	if !ok {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}

	now := time.Now()
	claims := jwt.MapClaims{
		"iss":            s.server.URL,
		"aud":            s.clientID,
		"sub":            user.Sub,
		"email":          user.Email,
		"email_verified": true,
		"name":           user.Name,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keyID
	idTokenStr, err := token.SignedString(s.privKey)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "fake-google-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idTokenStr,
	})
}
