package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"gamescale/control/store"

	"github.com/gofiber/fiber/v3"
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

func extractBearerToken(header string) string {
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func authError(c fiber.Ctx, status int, message string) error {
	c.Set("Content-Type", "text/plain; charset=utf-8")
	c.Set("X-Content-Type-Options", "nosniff")
	return c.Status(status).SendString(message + "\n")
}

func RequireUser(secret []byte, st *store.Store) func(fiber.Handler) fiber.Handler {
	return func(next fiber.Handler) fiber.Handler {
		return func(c fiber.Ctx) error {
			tokenStr := extractBearerToken(c.Get("Authorization"))
			if tokenStr == "" {
				return authError(c, http.StatusUnauthorized, `{"error":"unauthorized","message":"missing bearer token"}`)
			}
			claims, err := VerifyToken(secret, tokenStr)
			if err != nil {
				return authError(c, http.StatusUnauthorized, `{"error":"unauthorized","message":"invalid token"}`)
			}
			u, err := st.GetUserByID(claims.Subject)
			if err != nil || u == nil {
				return authError(c, http.StatusUnauthorized, `{"error":"unauthorized","message":"user not found"}`)
			}
			if u.Status == "blocked" {
				return authError(c, http.StatusForbidden, `{"error":"forbidden","message":"user is blocked"}`)
			}
			c.SetContext(ContextWithUser(c.Context(), u))
			return next(c)
		}
	}
}

func RequireAdmin(secret []byte, st *store.Store) func(fiber.Handler) fiber.Handler {
	return func(next fiber.Handler) fiber.Handler {
		return RequireUser(secret, st)(func(c fiber.Ctx) error {
			u := UserFromContext(c.Context())
			if u == nil || u.Role != "admin" {
				return authError(c, http.StatusForbidden, `{"error":"forbidden","message":"admin role required"}`)
			}
			return next(c)
		})
	}
}

func RequireServerToken(st *store.Store) func(fiber.Handler) fiber.Handler {
	return func(next fiber.Handler) fiber.Handler {
		return func(c fiber.Ctx) error {
			tokenStr := extractBearerToken(c.Get("Authorization"))
			if tokenStr == "" {
				return authError(c, http.StatusUnauthorized, `{"error":"unauthorized","message":"missing bearer token"}`)
			}
			h := sha256.Sum256([]byte(tokenStr))
			srv, err := st.GetGameServerByTokenHash(hex.EncodeToString(h[:]))
			if err != nil || srv == nil {
				return authError(c, http.StatusUnauthorized, `{"error":"unauthorized","message":"invalid server token"}`)
			}
			c.SetContext(ContextWithServer(c.Context(), srv))
			return next(c)
		}
	}
}
