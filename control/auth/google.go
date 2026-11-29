package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type GoogleClaims struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	EmailVerified bool   `json:"email_verified"`
}

type PendingLogin struct {
	State        string
	CodeVerifier string
	RedirectURI  string
	CLIState     string
	BrowserAdmin bool
	ExpiresAt    time.Time
}

type GoogleAuth struct {
	clientID     string
	clientSecret string
	publicURL    string
	provider     *oidc.Provider
	verifier     *oidc.IDTokenVerifier
	oauth2Config oauth2.Config
	pending      sync.Map // state string -> PendingLogin
}

func ValidateRedirectURI(redirectURI, publicURL string) error {
	trimmedRedirect := strings.TrimSpace(redirectURI)
	trimmedPublic := strings.TrimRight(strings.TrimSpace(publicURL), "/")

	if trimmedPublic != "" && trimmedRedirect == trimmedPublic+"/auth/google/callback" {
		return nil
	}

	u, err := url.Parse(trimmedRedirect)
	if err != nil {
		return fmt.Errorf("invalid redirect_uri: %w", err)
	}

	if u.Scheme != "http" {
		return fmt.Errorf("redirect_uri scheme must be http for loopback, got %q", u.Scheme)
	}

	if u.Path != "/callback" {
		return fmt.Errorf("redirect_uri path must be /callback, got %q", u.Path)
	}

	host, _, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Host
	}

	if host == "127.0.0.1" || host == "::1" || host == "[::1]" || host == "localhost" {
		return nil
	}

	return fmt.Errorf("redirect_uri %q not allowed; must be loopback or %s/auth/google/callback", redirectURI, publicURL)
}

func NewGoogleAuth(ctx context.Context, clientID, clientSecret, issuerURL, publicURL string) (*GoogleAuth, error) {
	if issuerURL == "" {
		issuerURL = "https://accounts.google.com"
	}
	publicURL = strings.TrimRight(publicURL, "/")

	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("init oidc provider: %w", err)
	}

	verifier := provider.Verifier(&oidc.Config{
		ClientID: clientID,
	})

	oauth2Config := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  publicURL + "/auth/google/callback",
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}

	return &GoogleAuth{
		clientID:     clientID,
		clientSecret: clientSecret,
		publicURL:    publicURL,
		provider:     provider,
		verifier:     verifier,
		oauth2Config: oauth2Config,
	}, nil
}

func (g *GoogleAuth) StartLogin(redirectURI, cliState string) (googleAuthURL string, internalState string, err error) {
	if err := ValidateRedirectURI(redirectURI, g.publicURL); err != nil {
		return "", "", err
	}
	return g.startLogin(redirectURI, cliState, false)
}

func (g *GoogleAuth) StartAdminLogin() (googleAuthURL string, internalState string, err error) {
	return g.startLogin("", "", true)
}

func (g *GoogleAuth) startLogin(redirectURI, cliState string, browserAdmin bool) (googleAuthURL string, internalState string, err error) {

	var stateBytes [32]byte
	if _, err := rand.Read(stateBytes[:]); err != nil {
		return "", "", fmt.Errorf("generate state: %w", err)
	}
	internalState = hex.EncodeToString(stateBytes[:])

	var verifierBytes [32]byte
	if _, err := rand.Read(verifierBytes[:]); err != nil {
		return "", "", fmt.Errorf("generate verifier: %w", err)
	}
	codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes[:])

	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	pending := PendingLogin{
		State:        internalState,
		CodeVerifier: codeVerifier,
		RedirectURI:  redirectURI,
		CLIState:     cliState,
		BrowserAdmin: browserAdmin,
		ExpiresAt:    time.Now().Add(10 * time.Minute),
	}
	g.pending.Store(internalState, pending)

	authURL := g.oauth2Config.AuthCodeURL(
		internalState,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.AccessTypeOffline,
	)

	return authURL, internalState, nil
}

func (g *GoogleAuth) HandleCallback(ctx context.Context, internalState, code, browserState string) (*PendingLogin, *oidc.IDToken, GoogleClaims, error) {
	raw, ok := g.pending.LoadAndDelete(internalState)
	if !ok {
		return nil, nil, GoogleClaims{}, errors.New("invalid or expired login state")
	}
	pending := raw.(PendingLogin)
	if time.Now().After(pending.ExpiresAt) {
		return &pending, nil, GoogleClaims{}, errors.New("login state expired")
	}
	if pending.BrowserAdmin && (browserState == "" || browserState != internalState) {
		return &pending, nil, GoogleClaims{}, errors.New("invalid browser login state")
	}

	oauth2Token, err := g.oauth2Config.Exchange(
		ctx,
		code,
		oauth2.SetAuthURLParam("code_verifier", pending.CodeVerifier),
	)
	if err != nil {
		return &pending, nil, GoogleClaims{}, fmt.Errorf("oauth code exchange: %w", err)
	}

	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return &pending, nil, GoogleClaims{}, errors.New("no id_token in token response")
	}

	idToken, err := g.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return &pending, nil, GoogleClaims{}, fmt.Errorf("verify id token: %w", err)
	}

	var claims GoogleClaims
	if err := idToken.Claims(&claims); err != nil {
		return &pending, nil, GoogleClaims{}, fmt.Errorf("parse id token claims: %w", err)
	}

	if !claims.EmailVerified {
		return &pending, nil, GoogleClaims{}, errors.New("google account email not verified")
	}

	return &pending, idToken, claims, nil
}
