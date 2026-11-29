package adminui

import (
	"embed"
	"io/fs"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/static"
)

//go:embed dist/index.html dist/assets
var bundle embed.FS

// Mount serves the built admin console without a filesystem fallback.
func Mount(app *fiber.App) {
	dist, err := fs.Sub(bundle, "dist")
	if err != nil {
		panic(err)
	}
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		panic(err)
	}
	methods := []string{fiber.MethodGet, fiber.MethodHead}
	app.Add(methods, "/admin", func(c fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		return c.Redirect().Status(fiber.StatusPermanentRedirect).To("/admin/")
	})
	app.Add(methods, "/admin/", func(c fiber.Ctx) error {
		c.Set("Content-Type", "text/html; charset=utf-8")
		c.Set("Cache-Control", "no-cache")
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("Referrer-Policy", "no-referrer")
		c.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		return c.Send(index)
	})
	assets := static.New("assets", static.Config{
		FS: dist,
		ModifyResponse: func(c fiber.Ctx) error {
			if c.Path() == "/admin/assets/solidui-license.txt" {
				c.Set("Cache-Control", "no-cache")
			} else {
				c.Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			c.Set("X-Content-Type-Options", "nosniff")
			return nil
		},
	})
	app.Add(methods, "/admin/assets/*", assets)
}
