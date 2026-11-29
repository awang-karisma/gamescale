package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"gamescale/control/store"
)

type userContextKey struct{}
type serverContextKey struct{}

func ContextWithUser(ctx context.Context, u *store.User) context.Context {
	return context.WithValue(ctx, userContextKey{}, u)
}

func UserFromContext(ctx context.Context) *store.User {
	u, _ := ctx.Value(userContextKey{}).(*store.User)
	return u
}

func ContextWithServer(ctx context.Context, s *store.GameServer) context.Context {
	return context.WithValue(ctx, serverContextKey{}, s)
}

func ServerFromContext(ctx context.Context) *store.GameServer {
	s, _ := ctx.Value(serverContextKey{}).(*store.GameServer)
	return s
}

func extractBearerToken(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return ""
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func RequireUser(secret []byte, st *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := extractBearerToken(r)
			if tokenStr == "" {
				http.Error(w, `{"error":"unauthorized","message":"missing bearer token"}`, http.StatusUnauthorized)
				return
			}

			claims, err := VerifyToken(secret, tokenStr)
			if err != nil {
				http.Error(w, `{"error":"unauthorized","message":"invalid token"}`, http.StatusUnauthorized)
				return
			}

			u, err := st.GetUserByID(claims.Subject)
			if err != nil || u == nil {
				http.Error(w, `{"error":"unauthorized","message":"user not found"}`, http.StatusUnauthorized)
				return
			}

			if u.Status == "blocked" {
				http.Error(w, `{"error":"forbidden","message":"user is blocked"}`, http.StatusForbidden)
				return
			}

			ctx := ContextWithUser(r.Context(), u)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func RequireAdmin(secret []byte, st *store.Store) func(http.Handler) http.Handler {
	userMiddleware := RequireUser(secret, st)
	return func(next http.Handler) http.Handler {
		return userMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := UserFromContext(r.Context())
			if u == nil || u.Role != "admin" {
				http.Error(w, `{"error":"forbidden","message":"admin role required"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}

func RequireServerToken(st *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := extractBearerToken(r)
			if tokenStr == "" {
				http.Error(w, `{"error":"unauthorized","message":"missing bearer token"}`, http.StatusUnauthorized)
				return
			}

			h := sha256.Sum256([]byte(tokenStr))
			tokenHash := hex.EncodeToString(h[:])

			srv, err := st.GetGameServerByTokenHash(tokenHash)
			if err != nil || srv == nil {
				http.Error(w, `{"error":"unauthorized","message":"invalid server token"}`, http.StatusUnauthorized)
				return
			}

			ctx := ContextWithServer(r.Context(), srv)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
