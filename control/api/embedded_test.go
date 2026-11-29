package api

import (
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"gamescale/control/adminui"
	"gamescale/internal/testutil/fiberhttp"

	"github.com/gofiber/fiber/v3"
)

func TestEmbeddedAdmin(t *testing.T) {
	baseURL := fiberhttp.Serve(t, func(baseURL string) *fiber.App {
		app := NewRouter(Config{PublicURL: baseURL}, nil, nil, nil).App()
		adminui.Mount(app)
		return app
	})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request := func(method, path string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, baseURL+path, nil)
		if err != nil { t.Fatal(err) }
		resp, err := client.Do(req)
		if err != nil { t.Fatal(err) }
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil { t.Fatal(err) }
		return resp, body
	}

	resp, _ := request(http.MethodGet, "/admin")
	if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != "/admin/" {
		t.Fatalf("admin redirect: status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, html := request(http.MethodGet, "/admin/")
	csp := "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-cache" || resp.Header.Get("Content-Security-Policy") != csp || resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("index response: status %d headers %v", resp.StatusCode, resp.Header)
	}
	if media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); media != "text/html" { t.Fatalf("index content type: %q", media) }

	assets := regexp.MustCompile(`(?:src|href)="(/admin/assets/[^" ]+\.(?:js|css))"`).FindAllSubmatch(html, -1)
	seen := map[string]bool{}
	resp, headBody := request(http.MethodHead, "/admin/")
	if resp.StatusCode != http.StatusOK || len(headBody) != 0 || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("HEAD index: status %d body length %d headers %v", resp.StatusCode, len(headBody), resp.Header)
	}
	resp, _ = request(http.MethodPost, "/admin/")
	if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST index: got %d, want 404 or 405", resp.StatusCode)
	}
	for _, match := range assets {
		path := string(match[1])
		ext := path[strings.LastIndex(path, ".")+1:]
		seen[ext] = true
		resp, body := request(http.MethodGet, path)
		media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || len(body) == 0 || resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || (ext == "css" && media != "text/css") || (ext == "js" && media != "text/javascript" && media != "application/javascript") {
			t.Errorf("asset %s: status %d headers %v", path, resp.StatusCode, resp.Header)
		}
		resp, body = request(http.MethodHead, path)
		if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Errorf("HEAD %s: status %d body length %d headers %v", path, resp.StatusCode, len(body), resp.Header)
		}
	}
	if !seen["js"] || !seen["css"] { t.Fatalf("index must reference JS and CSS assets: %s", html) }
	resp, _ = request(http.MethodGet, "/admin/assets/solidui-license.txt")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-cache" { t.Errorf("license: status %d headers %v", resp.StatusCode, resp.Header) }
	for _, path := range []string{"/admin/assets/does-not-exist.js", "/admin/unknown", "/api/v1/unknown", "/auth/unknown"} {
		resp, _ := request(http.MethodGet, path)
		if resp.StatusCode != http.StatusNotFound { t.Errorf("GET %s: got %d, want 404", path, resp.StatusCode) }
	}
}
