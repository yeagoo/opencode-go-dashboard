package admin

import (
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
	"github.com/yeagoo/opencode-go-dashboard/pool"
)

const ctxCFAccessEmailKey = "cf_access_email"

// NewCFAccessMiddleware builds the Cloudflare Access JWT verification middleware
// from active configuration. When Cloudflare Access is not configured, it returns
// a no-op pass-through middleware.
func NewCFAccessMiddleware() (gin.HandlerFunc, error) {
	cfg := config.Get()
	if !cfg.CFAccessEnabled() {
		return func(c *gin.Context) { c.Next() }, nil
	}
	verifier, err := security.NewCloudflareAccessVerifier(security.CloudflareAccessConfig{
		TeamDomain: cfg.CFAccessTeamDomain,
		Audiences:  cfg.CFAccessAudiences(),
	})
	if err != nil {
		return nil, err
	}
	return CFAccessMiddleware(verifier), nil
}

// CFAccessMiddleware returns a Gin middleware that enforces Cloudflare Access JWT
// verification on protected routes. A nil verifier acts as a pass-through.
func CFAccessMiddleware(verifier *security.CloudflareAccessVerifier) gin.HandlerFunc {
	if verifier == nil {
		return func(c *gin.Context) { c.Next() }
	}
	return func(c *gin.Context) {
		identity, err := verifier.VerifyRequest(c.Request.Context(), c.Request)
		if err != nil {
			log.Printf("warn: cloudflare access denied %s %s from %s: %v", c.Request.Method, c.Request.URL.Path, c.ClientIP(), err)
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "cloudflare access authentication required",
			})
			return
		}
		if identity != "" {
			c.Set(ctxCFAccessEmailKey, identity)
		}
		c.Next()
	}
}

// MountAdminApp registers both the /admin API endpoints and /admin SPA static routes
// on root behind cfGuard while leaving all public API endpoints untouched.
func MountAdminApp(root *gin.Engine, p *pool.Picker, spa http.Handler, cfGuard gin.HandlerFunc) {
	if cfGuard == nil {
		cfGuard = func(c *gin.Context) { c.Next() }
	}
	adminGroup := root.Group("/admin")
	adminGroup.Use(cfGuard)
	MountWithPicker(adminGroup, p)

	if spa != nil {
		spaWrap := gin.WrapH(spa)
		root.GET("/admin", cfGuard, spaWrap)
		root.GET("/admin/", cfGuard, spaWrap)
	}

	root.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path
		if spa != nil && (path == "/admin" || strings.HasPrefix(path, "/admin/")) {
			cfGuard(c)
			if c.IsAborted() {
				return
			}
			spa.ServeHTTP(c.Writer, c.Request)
			return
		}
		c.Writer.WriteHeader(http.StatusNotFound)
	})
}
