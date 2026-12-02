package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

type rateLimiter struct {
	inner *SlidingWindowLimiter
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{inner: NewSlidingWindowLimiter(time.Minute)}
}

// allow always evaluates against the live tok.RateLimitRPM value so dynamic
// admin updates take effect immediately without stale window limits.
func (rl *rateLimiter) allow(tok *store.Token) bool {
	if tok == nil || tok.RateLimitRPM <= 0 {
		return true
	}
	return rl.inner.Allow("tok:"+strconv.FormatUint(uint64(tok.ID), 10), tok.RateLimitRPM)
}

// RateLimitMiddleware returns a Gin middleware that enforces per-token RPM limits.
func RateLimitMiddleware() gin.HandlerFunc {
	rl := newRateLimiter()
	return func(c *gin.Context) {
		tokAny, exists := c.Get("token")
		if !exists {
			c.Next()
			return
		}
		tok, ok := tokAny.(*store.Token)
		if !ok || tok == nil {
			c.Next()
			return
		}
		if !rl.allow(tok) {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": gin.H{
					"type":    "rate_limit_exceeded",
					"message": "rate limit exceeded for this token",
				},
			})
			return
		}
		c.Next()
	}
}
