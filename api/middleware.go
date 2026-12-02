package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

var errConflictingAuth = errors.New("conflicting authentication credentials provided")

func isGeminiPath(path string) bool {
	return strings.HasPrefix(path, "/v1beta/") || strings.HasPrefix(path, "/google/v1beta/")
}

// extractToken extracts a single non-conflicting gateway token and immediately
// purges query-string credentials (?key= / ?api_key=) from c.Request.URL.
func extractToken(c *gin.Context) (string, error) {
	var candidates []string
	addCandidate := func(raw string) {
		v := strings.TrimSpace(raw)
		if v != "" {
			candidates = append(candidates, v)
		}
	}

	if h := c.GetHeader("Authorization"); h != "" {
		if len(h) >= 7 && strings.EqualFold(h[:7], "bearer ") {
			addCandidate(h[7:])
		} else {
			addCandidate(h)
		}
	}
	if k := c.GetHeader("x-api-key"); k != "" {
		addCandidate(k)
	}
	if gk := c.GetHeader("x-goog-api-key"); gk != "" {
		addCandidate(gk)
	}

	path := c.Request.URL.Path
	q := c.Request.URL.Query()
	queryModified := false
	if isGeminiPath(path) && q.Get("key") != "" {
		addCandidate(q.Get("key"))
		q.Del("key")
		queryModified = true
	}
	if q.Get("api_key") != "" {
		addCandidate(q.Get("api_key"))
		q.Del("api_key")
		queryModified = true
	}
	// Purge sensitive query parameters from Request.URL immediately after extraction.
	if queryModified {
		c.Request.URL.RawQuery = q.Encode()
	}

	if len(candidates) == 0 {
		return "", nil
	}
	first := candidates[0]
	for _, other := range candidates[1:] {
		if other != first {
			return "", errConflictingAuth
		}
	}
	return first, nil
}

// Auth validates a gateway token via HMAC-SHA256 hot snapshot lookup.
func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		val, err := extractToken(c)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
				"error": gin.H{
					"type":    "invalid_request_error",
					"message": err.Error(),
				},
			})
			return
		}
		if val == "" {
			abortAuth(c, "missing api key")
			return
		}
		t := pool.FindToken(val)
		if t == nil || !t.Enabled {
			abortAuth(c, "invalid api key")
			return
		}
		if pool.IsExpired(t) {
			abortAuth(c, "api key expired")
			return
		}
		c.Set("token", t)
		c.Next()
	}
}

// RequestLimitMiddleware enforces per-token MaxRequests using atomic DB reservation.
func RequestLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokAny, exists := c.Get("token")
		if !exists {
			c.Next()
			return
		}
		tok, ok := tokAny.(*store.Token)
		if !ok || tok == nil || tok.MaxRequests <= 0 {
			c.Next()
			return
		}
		reserved, err := store.TryReserveRequest(tok.ID)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
				"error": gin.H{
					"type":    "service_unavailable",
					"message": "request limit service temporarily unavailable",
				},
			})
			return
		}
		if !reserved {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": gin.H{
					"type":    "request_limit_exceeded",
					"message": "this token has reached its total request limit",
				},
			})
			return
		}
		c.Set(ctxRequestReservedKey, true)
		defer releaseReservedRequest(c)
		c.Next()
	}
}

func abortAuth(c *gin.Context, msg string) {
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error": gin.H{
			"type":    "authentication_error",
			"message": msg,
		},
	})
}
