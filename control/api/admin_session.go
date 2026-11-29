package api

import (
 "fmt"
 "log"
 "net"
 "net/url"
 "strings"
 "time"

 "gamescale/control/auth"
 "github.com/gofiber/fiber/v3"
 "github.com/gofiber/fiber/v3/extractors"
 "github.com/gofiber/fiber/v3/middleware/session"
)

const adminCookie = "gamescale_admin_session"

// normalizedOrigin accepts only an origin, including an optional root slash.
func normalizedOrigin(raw string, allowLoopbackHTTP bool) (string, bool) {
 u, err := url.Parse(raw)
 if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Hostname() == "" { return "", false }
 scheme := strings.ToLower(u.Scheme)
 host := strings.ToLower(u.Hostname())
 if scheme != "https" {
  if scheme != "http" || !allowLoopbackHTTP { return "", false }
  ip := net.ParseIP(host)
  if host != "localhost" && (ip == nil || !ip.IsLoopback()) { return "", false }
 }
 port := u.Port()
 if port == "" { if scheme == "https" { port = "443" } else { port = "80" } }
 return scheme + "://" + net.JoinHostPort(host, port), true
}

func (r *Router) initAdminSessions() {
 origin, ok := normalizedOrigin(r.cfg.PublicURL, true)
 if !ok { return }
 r.adminOrigin = origin
 r.adminSessions = session.NewStore(session.Config{Extractor:extractors.FromCookie(adminCookie), CookiePath:"/", CookieHTTPOnly:true, CookieSecure:strings.HasPrefix(origin,"https://"), CookieSameSite:fiber.CookieSameSiteLaxMode, CookieSessionOnly:true, IdleTimeout:8*time.Hour})
}

func noStore(c fiber.Ctx) { c.Set("Cache-Control", "no-store") }
func sessionError(c fiber.Ctx, err error) error { log.Printf("admin session error: %v", err); jsonError(c, 500, "session_error", "Admin session unavailable"); return nil }
func originRequired(c fiber.Ctx) error { jsonError(c, 503, "admin_origin_required", "Admin sign-in requires an HTTPS public URL or loopback HTTP"); return nil }
func adminUnauthorized(c fiber.Ctx, status int, message string) error { c.Set("Content-Type","text/plain; charset=utf-8"); c.Set("X-Content-Type-Options","nosniff"); return c.Status(status).SendString(message+"\n") }

func (r *Router) handleAdminLogin(c fiber.Ctx) error {
 noStore(c)
 if r.adminSessions == nil { return originRequired(c) }
 s, err := r.adminSessions.Get(c); if err != nil { return sessionError(c,err) }; defer s.Release()
 if id, ok := s.Get("user_id").(string); ok && id != "" { return c.Redirect().Status(302).To("/admin/") }
 target, state, err := r.googleAuth.StartAdminLogin(); if err != nil { return sessionError(c,err) }
 s.Set("oauth_state",state); s.SetIdleTimeout(10*time.Minute)
 if err = s.Save(); err != nil { return sessionError(c,err) }
 return c.Redirect().Status(302).To(target)
}

func (r *Router) handleAdminLogout(c fiber.Ctx) error {
 noStore(c)
 if r.adminSessions == nil { return originRequired(c) }
 origin, ok := normalizedOrigin(c.Get("Origin"),true)
 if !ok || origin != r.adminOrigin { jsonError(c,403,"forbidden","same-origin request required"); return nil }
 if c.Cookies(adminCookie) != "" { s, err := r.adminSessions.Get(c); if err != nil { return sessionError(c,err) }; defer s.Release(); if err := s.Destroy(); err != nil { return sessionError(c,err) } }
 return c.SendStatus(204)
}

func (r *Router) adminQueueAuth(next fiber.Handler) fiber.Handler {
 bearer := auth.RequireAdmin(r.cfg.JWTSecret,r.store)(next)
 return func(c fiber.Ctx) error {
  noStore(c)
  present := false
  c.Request().Header.VisitAll(func(k, _ []byte) { if strings.EqualFold(string(k),"Authorization") { present = true } })
  if c.Method() != "GET" || present { return bearer(c) }
  if r.adminSessions == nil || c.Cookies(adminCookie) == "" { return adminUnauthorized(c,401,`{"error":"unauthorized","message":"missing bearer token"}`) }
  s, err := r.adminSessions.Get(c); if err != nil { return sessionError(c,err) }; defer s.Release()
  id, _ := s.Get("user_id").(string)
  if id == "" { return adminUnauthorized(c,401,`{"error":"unauthorized","message":"missing bearer token"}`) }
  u, err := r.store.GetUserByID(id); if err != nil { return sessionError(c,fmt.Errorf("load admin user: %w",err)) }
  if u == nil { return adminUnauthorized(c,401,`{"error":"unauthorized","message":"user not found"}`) }
  if u.Status == "blocked" || u.Role != "admin" { if err := s.Destroy(); err != nil { return sessionError(c,err) }; return adminUnauthorized(c,403,`{"error":"forbidden","message":"admin role required"}`) }
  c.SetContext(auth.ContextWithUser(c.Context(),u)); return next(c)
 }
}
