package api

import (
	"context"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

const (
	maxRequestBodyBytes = 32 << 20 // 32 MiB
	maxRateLimitKeyLen  = 128
	maxRateLimitEntries = 10000
)

func bodyLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBodyBytes)
		c.Next()
	}
}

// NewRouter builds the public API router: liveness/readiness probes and gateway endpoints.
func NewRouter(p *pool.Picker) *gin.Engine {
	r := gin.New()
	if proxies := config.Get().TrustedProxyList(); len(proxies) > 0 {
		if err := r.SetTrustedProxies(proxies); err != nil {
			log.Printf("warn: invalid TRUSTED_PROXIES (%v); trusting no forwarding headers", err)
			_ = r.SetTrustedProxies(nil)
		}
	} else {
		_ = r.SetTrustedProxies(nil)
	}
	r.Use(gin.Recovery())
	r.Use(requestLogger())
	r.Use(corsMiddleware())
	r.Use(bodyLimitMiddleware())

	r.GET("/health", health)
	r.GET("/healthz", health)
	r.GET("/readyz", readyz)
	r.GET("/", health)

	v1 := r.Group("/v1")
	v1.GET("/models", listModels)

	rateLimit := RateLimitMiddleware()
	reqLimit := RequestLimitMiddleware()

	auth := v1.Group("", Auth(), rateLimit, reqLimit)
	registerProxyRoutes(auth, p)

	// OpenCode clients sometimes hit bare endpoints without /v1; mirror them.
	auth2 := r.Group("", Auth(), rateLimit, reqLimit)
	registerProxyRoutes(auth2, p)
	r.GET("/models", listModels)

	// Official SystemOne decision path & Gemini /v1beta passthrough paths.
	auth2.POST("/systemone/v1/systemone", proxyDecisions(p))
	v1beta := r.Group("/v1beta", Auth(), rateLimit, reqLimit)
	v1beta.POST("/models/*action", proxyGemini(p))
	gv1beta := r.Group("/google/v1beta", Auth(), rateLimit, reqLimit)
	gv1beta.POST("/models/*action", proxyGemini(p))

	return r
}

func health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":  "ok",
		"service": "opencode-go-dashboard",
	})
}

func readyz(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if err := store.CheckReady(ctx); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status":  "not_ready",
			"service": "opencode-go-dashboard",
			"error":   err.Error(),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status":  "ready",
		"service": "opencode-go-dashboard",
	})
}

func registerProxyRoutes(rg *gin.RouterGroup, p *pool.Picker) {
	rg.POST("/chat/completions", proxyChat(p))
	rg.POST("/messages", proxyMessages(p))
	rg.POST("/responses", proxyResponses(p))
	rg.POST("/embeddings", proxyEmbeddings(p))
	rg.POST("/decisions", proxyDecisions(p))
}

func requestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		latency := time.Since(start)
		// Deliberately ignore URL.RawQuery so secrets like ?key= never reach logs.
		_ = latency
	}
}

func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Api-Key, X-Goog-Api-Key, Anthropic-Version, X-Opencode-Session")
		c.Header("Access-Control-Max-Age", "86400")

		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// SlidingWindowLimiter enforces per-key/IP requests-per-minute limits with bounded
// cardinality, periodic stale-window eviction, and live limit updates.
type SlidingWindowLimiter struct {
	mu          sync.Mutex
	windows     map[string]*slidingWindow
	windowSpan  time.Duration
	lastSweepAt time.Time
}

type slidingWindow struct {
	timestamps []time.Time
	lastSeen   time.Time
}

// NewSlidingWindowLimiter creates a bounded sliding-window rate limiter.
func NewSlidingWindowLimiter(span time.Duration) *SlidingWindowLimiter {
	if span <= 0 {
		span = time.Minute
	}
	return &SlidingWindowLimiter{
		windows:     make(map[string]*slidingWindow),
		windowSpan:  span,
		lastSweepAt: time.Now(),
	}
}

// Allow checks whether key fits under limitPerWindow (<= 0 means unlimited).
func (l *SlidingWindowLimiter) Allow(key string, limitPerWindow int) bool {
	if limitPerWindow <= 0 {
		return true
	}
	key = normalizeRateLimitKey(key)
	now := time.Now()
	cutoff := now.Add(-l.windowSpan)

	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastSweepAt) >= l.windowSpan || len(l.windows) >= maxRateLimitEntries {
		l.sweepLocked(cutoff)
		l.lastSweepAt = now
	}

	w, ok := l.windows[key]
	if !ok {
		if len(l.windows) >= maxRateLimitEntries {
			l.evictOldestLocked()
		}
		w = &slidingWindow{}
		l.windows[key] = w
	}

	valid := w.timestamps[:0]
	for _, ts := range w.timestamps {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	w.timestamps = valid
	w.lastSeen = now

	if len(w.timestamps) >= limitPerWindow {
		return false
	}
	w.timestamps = append(w.timestamps, now)
	return true
}

func (l *SlidingWindowLimiter) sweepLocked(cutoff time.Time) {
	for k, w := range l.windows {
		if w.lastSeen.Before(cutoff) {
			delete(l.windows, k)
		}
	}
}

func (l *SlidingWindowLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, w := range l.windows {
		if oldestKey == "" || w.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = w.lastSeen
		}
	}
	if oldestKey != "" {
		delete(l.windows, oldestKey)
	}
}

func normalizeRateLimitKey(key string) string {
	key = strings.TrimSpace(key)
	if len(key) > maxRateLimitKeyLen {
		return key[:maxRateLimitKeyLen]
	}
	return key
}
