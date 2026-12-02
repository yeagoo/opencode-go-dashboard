package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/yeagoo/opencode-go-dashboard/api"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/modelsync"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
	"github.com/yeagoo/opencode-go-dashboard/version"
)

var (
	picker       *pool.Picker
	loginLimiter = api.NewSlidingWindowLimiter(time.Minute)
)

// MountWithPicker attaches the admin API with access to the KEY pool.
func MountWithPicker(rg *gin.RouterGroup, p *pool.Picker) {
	picker = p
	Mount(rg)
}

// Mount attaches the admin API under rg (typically "/admin").
func Mount(rg *gin.RouterGroup) {
	rg.POST("/login", login)

	authed := rg.Group("")
	authed.Use(adminAuth())
	{
		authed.GET("/health", poolHealth)
		authed.GET("/version", versionInfo)
		authed.GET("/keys", listKeys)
		authed.POST("/keys", createKey)
		authed.PATCH("/keys/:id", updateKey)
		authed.POST("/keys/:id/toggle", toggleKey)
		authed.POST("/keys/:id/reset", resetKeyCooldown)
		authed.GET("/keys/:id/quota", fetchKeyQuota)
		authed.POST("/keys/quota/refresh-all", refreshAllQuotas)
		authed.DELETE("/keys/:id", deleteKey)
		authed.POST("/playground/chat", playgroundChat)

		authed.GET("/tokens", listTokens)
		authed.POST("/tokens", createTokenAdmin)
		authed.PATCH("/tokens/:id", updateToken)
		authed.DELETE("/tokens/:id", deleteToken)

		authed.GET("/stats", stats)
		authed.GET("/usage", listUsageLogs)
		authed.GET("/usage/:request_id/attempts", getUsageAttempts)

		authed.GET("/models", listModelsAdmin)
		authed.POST("/models/sync", syncModels)
		authed.POST("/models/rebuild", rebuildModels)
		authed.POST("/models", upsertModel)
		authed.PATCH("/models/:id", updateModel)
		authed.POST("/models/:id/toggle", toggleModel)
		authed.DELETE("/models/:id", deleteModel)

		authed.GET("/model-mappings", listModelMappingsAdmin)
		authed.POST("/model-mappings", upsertModelMapping)
		authed.DELETE("/model-mappings/*source", deleteModelMapping)
	}
}

func login(c *gin.Context) {
	limit := config.Get().AdminLoginRateLimit
	if limit > 0 && !loginLimiter.Allow("ip:"+c.ClientIP(), limit) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many login attempts, please retry later"})
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if !subtleEqual(body.Password, config.Get().AdminPassword) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid password"})
		return
	}
	now := time.Now()
	jti, err := randomTokenID()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "generate jti: " + err.Error()})
		return
	}
	claims := jwt.MapClaims{
		"role": "admin",
		"iss":  "opencode-go",
		"aud":  "admin",
		"iat":  now.Unix(),
		"jti":  jti,
		"exp":  now.Add(12 * time.Hour).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(config.Get().JWTSecret))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "sign jwt: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"token": signed})
}

func adminAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.GetHeader("Authorization")
		if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing bearer token"})
			return
		}
		raw := strings.TrimSpace(h[7:])
		claims := jwt.MapClaims{}
		token, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
			return []byte(config.Get().JWTSecret), nil
		},
			jwt.WithValidMethods([]string{"HS256"}),
			jwt.WithIssuer("opencode-go"),
			jwt.WithAudience("admin"),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
		)
		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}
		if _, ok := claims["iat"]; !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing iat"})
			return
		}
		if role, _ := claims["role"].(string); role != "admin" {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "not admin"})
			return
		}
		c.Next()
	}
}

func poolHealth(c *gin.Context) {
	channels := []string{"go", "zen", "ollama"}
	pools := map[string]any{}
	for _, ch := range channels {
		pools[ch] = picker.Stats(ch)
	}
	dbStats := store.Stats(c.Request.Context())
	readyErr := store.CheckReady(c.Request.Context())
	syncStates, _ := store.LoadSyncStates()
	c.JSON(http.StatusOK, gin.H{
		"status":      "ok",
		"ready":       readyErr == nil,
		"pools":       pools,
		"db":          dbStats,
		"sync_states": syncStates,
	})
}

func versionInfo(c *gin.Context) {
	resp := gin.H{
		"version":    version.Version,
		"repo":       version.Repo,
		"github_url": version.GitHubURL(),
	}
	latest, err := version.FetchLatestRelease(c.Request.Context())
	if err == nil && latest.Tag != "" {
		resp["latest"] = gin.H{
			"tag":              latest.Tag,
			"name":             latest.Name,
			"html_url":         latest.HTMLURL,
			"published_at":     latest.PublishedAt,
			"update_available": version.Compare(version.Version, latest.Tag) < 0,
		}
	} else {
		resp["latest"] = nil
		resp["update_available"] = false
	}
	c.JSON(http.StatusOK, resp)
}

// --- Keys ---

type keyDTO struct {
	store.Key
	Value     string `json:"value"` // masked preview only, backward-compatible JSON key
	LastQuota any    `json:"last_quota,omitempty"`
}

func decorateKey(k store.Key) keyDTO {
	dto := keyDTO{
		Key:   k,
		Value: k.ValuePreview,
	}
	if strings.TrimSpace(k.QuotaSnapshotJSON) == "" {
		return dto
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(k.QuotaSnapshotJSON), &payload); err == nil && len(payload) > 0 {
		dto.LastQuota = payload
	}
	return dto
}

func listKeys(c *gin.Context) {
	ch := strings.TrimSpace(c.Query("channel"))
	if ch == "" {
		ch = strings.TrimSpace(c.Query("group"))
	}
	keys, err := pool.AllByGroup(ch)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	items := make([]keyDTO, 0, len(keys))
	for _, k := range keys {
		items = append(items, decorateKey(k))
	}
	c.JSON(http.StatusOK, gin.H{"data": items})
}

func createKey(c *gin.Context) {
	var body struct {
		Value      string `json:"value" binding:"required"`
		Channel    string `json:"channel"`
		Group      string `json:"group"`
		KeyGroup   string `json:"key_group"`
		QuotaScope string `json:"quota_scope"`
		Label      string `json:"label"`
		Weight     int    `json:"weight"`
		ProxyURL   string `json:"proxy_url"`
		PlanTier   string `json:"plan_tier"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	channel := strings.TrimSpace(body.Channel)
	if channel == "" {
		channel = strings.TrimSpace(body.Group)
	}
	if channel == "" {
		channel = "go"
	}
	keyGroup := strings.TrimSpace(body.KeyGroup)
	if keyGroup == "" && body.Group != "" && !strings.EqualFold(strings.TrimSpace(body.Group), channel) {
		keyGroup = strings.TrimSpace(body.Group)
	}

	proxyURL := strings.TrimSpace(body.ProxyURL)
	if proxyURL != "" {
		if _, err := upstream.ValidateProxyURL(proxyURL); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy_url: " + err.Error()})
			return
		}
	}

	k, err := store.CreateKey(store.CreateKeyInput{
		Channel:    channel,
		KeyGroup:   keyGroup,
		QuotaScope: body.QuotaScope,
		Value:      body.Value,
		Label:      body.Label,
		Weight:     body.Weight,
		ProxyURL:   proxyURL,
		PlanTier:   body.PlanTier,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, decorateKey(*k))
}

func updateKey(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	var body struct {
		Channel    *string `json:"channel"`
		Group      *string `json:"group"`
		KeyGroup   *string `json:"key_group"`
		QuotaScope *string `json:"quota_scope"`
		Value      *string `json:"value"`
		Label      *string `json:"label"`
		Weight     *int    `json:"weight"`
		ProxyURL   *string `json:"proxy_url"`
		Enabled    *bool   `json:"enabled"`
		PlanTier   *string `json:"plan_tier"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if body.ProxyURL != nil && strings.TrimSpace(*body.ProxyURL) != "" {
		if _, err := upstream.ValidateProxyURL(*body.ProxyURL); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy_url: " + err.Error()})
			return
		}
	}

	keyGroup := body.KeyGroup
	if keyGroup == nil && body.Group != nil {
		g := strings.TrimSpace(*body.Group)
		if g == "go" || g == "zen" || g == "ollama" {
			if body.Channel == nil {
				body.Channel = &g
			}
		} else {
			keyGroup = &g
		}
	}

	updated, err := store.UpdateKey(id, store.UpdateKeyInput{
		Channel:    body.Channel,
		KeyGroup:   keyGroup,
		QuotaScope: body.QuotaScope,
		Value:      body.Value,
		Label:      body.Label,
		Enabled:    body.Enabled,
		Weight:     body.Weight,
		ProxyURL:   body.ProxyURL,
		PlanTier:   body.PlanTier,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, decorateKey(*updated))
}

func toggleKey(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	updated, err := store.ToggleKey(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, decorateKey(*updated))
}

func resetKeyCooldown(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	picker.ResetCooldown(id)
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": "cooldown cleared"})
}

func deleteKey(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	if err := store.DeleteKey(id); err != nil && !errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func fetchKeyQuota(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	k, err := store.GetKeyByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	ctx := c.Request.Context()
	now := time.Now().UTC()

	var syncRes QuotaSyncResult
	var syncErr error
	if k.Channel == "go" && (c.Query("refresh") == "1" || c.Query("refresh") == "true" || isQuotaStale(k.QuotaCheckedAt)) {
		qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		syncRes, syncErr = RefreshKeyQuotaSingleflight(qCtx, k.ID)
		cancel()
		if reloaded, rErr := store.GetKeyByID(k.ID); rErr == nil {
			k = reloaded
		}
	}

	rollingStart := now.Add(-5 * time.Hour)
	weeklyStart := now.Add(-7 * 24 * time.Hour)
	monthlyStart := now.Add(-30 * 24 * time.Hour)

	totalStats, _ := store.GetKeyUsageStats(ctx, k.ID, nil)
	rollingStats, _ := store.GetKeyUsageStats(ctx, k.ID, &rollingStart)
	weeklyStats, _ := store.GetKeyUsageStats(ctx, k.ID, &weeklyStart)
	monthlyStats, _ := store.GetKeyUsageStats(ctx, k.ID, &monthlyStart)

	payload := gin.H{
		"key_id":         k.ID,
		"channel":        k.Channel,
		"quota_scope":    k.QuotaScope,
		"checked_at":     k.QuotaCheckedAt,
		"stale":          isQuotaStale(k.QuotaCheckedAt),
		"supported":      k.Channel == "go",
		"plan_tier":      k.PlanTier,
		"rolling_pct":    k.RollingPct,
		"rolling_status": k.RollingStatus,
		"rolling_reset":  k.RollingResetAt,
		"weekly_pct":     k.WeeklyPct,
		"weekly_status":  k.WeeklyStatus,
		"weekly_reset":   k.WeeklyResetAt,
		"monthly_pct":    k.MonthlyPct,
		"monthly_status": k.MonthlyStatus,
		"monthly_reset":  k.MonthlyResetAt,
		"quota_error":    k.QuotaError,
		"local_usage": gin.H{
			"total":   totalStats,
			"rolling": rollingStats,
			"weekly":  weeklyStats,
			"monthly": monthlyStats,
		},
	}
	if syncRes.Status != "" {
		payload["sync_status"] = syncRes.Status
	}
	if syncErr != nil {
		payload["sync_error"] = syncErr.Error()
	}
	c.JSON(http.StatusOK, payload)
}

// --- Tokens ---

type tokenDTO struct {
	store.Token
	AllowedGroups     string `json:"allowed_groups"`
	TotalRequests     int64  `json:"total_requests"`
	TotalInputTokens  int64  `json:"total_input_tokens"`
	TotalOutputTokens int64  `json:"total_output_tokens"`
	TotalTokens       int64  `json:"total_tokens"`
	TodayRequests     int64  `json:"today_requests"`
	TodayTokens       int64  `json:"today_tokens"`
	TodaySpendNano    int64  `json:"today_spend_nano"`
	LastHourRequests  int64  `json:"last_hour_requests"`
	LastHourTokens    int64  `json:"last_hour_tokens"`
}

func decorateTokens(ctx context.Context, tokens []store.Token) []tokenDTO {
	items := make([]tokenDTO, 0, len(tokens))
	if len(tokens) == 0 {
		return items
	}
	ids := make([]uint, 0, len(tokens))
	for _, tk := range tokens {
		ids = append(ids, tk.ID)
	}
	now := time.Now().UTC()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	lastHour := now.Add(-time.Hour)

	total, _ := store.GetTokenUsageAggregates(ctx, ids, nil)
	today, _ := store.GetTokenUsageAggregates(ctx, ids, &todayStart)
	lastHourStats, _ := store.GetTokenUsageAggregates(ctx, ids, &lastHour)

	for _, tk := range tokens {
		dto := tokenDTO{
			Token:          tk,
			AllowedGroups:  store.FormatAllowedChannelsSummary(tk.AllowedChannels),
			TodaySpendNano: store.TokenDailySpendNano(tk.ID, now),
		}
		if s, ok := total[tk.ID]; ok {
			dto.TotalRequests = s.Requests
			dto.TotalInputTokens = s.InputTokens
			dto.TotalOutputTokens = s.OutputTokens
			dto.TotalTokens = s.TotalTokens
		}
		if s, ok := today[tk.ID]; ok {
			dto.TodayRequests = s.Requests
			dto.TodayTokens = s.TotalTokens
		}
		if s, ok := lastHourStats[tk.ID]; ok {
			dto.LastHourRequests = s.Requests
			dto.LastHourTokens = s.TotalTokens
		}
		items = append(items, dto)
	}
	return items
}

func listTokens(c *gin.Context) {
	ts, err := pool.AllTokens()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": decorateTokens(c.Request.Context(), ts)})
}

func createTokenAdmin(c *gin.Context) {
	var body struct {
		Name               string     `json:"name"`
		Description        string     `json:"description"`
		AllowedChannels    []string   `json:"allowed_channels"`
		AllowedGroups      string     `json:"allowed_groups"`
		AllowedModels      []string   `json:"allowed_models"`
		AllowPaygFallback  bool       `json:"allow_payg_fallback"`
		DailyCostLimitNano *int64     `json:"daily_cost_limit_nano"`
		RateLimit          int        `json:"rate_limit"`
		MaxRequests        int        `json:"max_requests"`
		GroupMultiplierBP  *int64     `json:"group_multiplier_bp"`
		ExpiresAt          *time.Time `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && err.Error() != "EOF" {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	channels := body.AllowedChannels
	if len(channels) == 0 && strings.TrimSpace(body.AllowedGroups) != "" {
		for _, g := range strings.Split(body.AllowedGroups, ",") {
			g = strings.TrimSpace(g)
			if g != "" {
				channels = append(channels, g)
			}
		}
	}
	for _, ch := range channels {
		if _, err := store.NormalizeChannel(ch); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	tk, rawPlain, err := store.CreateToken(store.CreateTokenInput{
		Name:               body.Name,
		Description:        body.Description,
		AllowedChannels:    channels,
		AllowedModels:      body.AllowedModels,
		AllowPaygFallback:  body.AllowPaygFallback,
		DailyCostLimitNano: body.DailyCostLimitNano,
		RateLimitRPM:       body.RateLimit,
		MaxRequests:        body.MaxRequests,
		GroupMultiplierBP:  body.GroupMultiplierBP,
		ExpiresAt:          body.ExpiresAt,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Plaintext token is returned STRICTLY once upon creation.
	c.JSON(http.StatusOK, gin.H{
		"id":                    tk.ID,
		"token":                 rawPlain,
		"token_preview":         tk.TokenPreview,
		"name":                  tk.Name,
		"description":           tk.Description,
		"enabled":               tk.Enabled,
		"allowed_channels":      tk.AllowedChannels,
		"allowed_groups":        store.FormatAllowedChannelsSummary(tk.AllowedChannels),
		"allowed_models":        tk.AllowedModels,
		"allow_payg_fallback":   tk.AllowPaygFallback,
		"daily_cost_limit_nano": tk.DailyCostLimitNano,
		"rate_limit":            tk.RateLimitRPM,
		"max_requests":          tk.MaxRequests,
		"requests_used":         tk.RequestsUsed,
		"group_multiplier_bp":   tk.GroupMultiplierBP,
		"expires_at":            tk.ExpiresAt,
		"created_at":            tk.CreatedAt,
		"updated_at":            tk.UpdatedAt,
	})
}

func updateToken(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	var body struct {
		Name               *string    `json:"name"`
		Description        *string    `json:"description"`
		AllowedChannels    *[]string  `json:"allowed_channels"`
		AllowedModels      *[]string  `json:"allowed_models"`
		AllowPaygFallback  *bool      `json:"allow_payg_fallback"`
		DailyCostLimitNano *int64     `json:"daily_cost_limit_nano"`
		ClearDailyCost     bool       `json:"clear_daily_cost"`
		RateLimit          *int       `json:"rate_limit"`
		MaxRequests        *int       `json:"max_requests"`
		GroupMultiplierBP  *int64     `json:"group_multiplier_bp"`
		ClearMultiplierBP  bool       `json:"clear_multiplier_bp"`
		Enabled            *bool      `json:"enabled"`
		ExpiresAt          *time.Time `json:"expires_at"`
		ClearExpiresAt     bool       `json:"clear_expires_at"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if body.AllowedChannels != nil {
		for _, ch := range *body.AllowedChannels {
			if _, err := store.NormalizeChannel(ch); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
	}

	updated, err := store.UpdateToken(id, store.UpdateTokenInput{
		Name:               body.Name,
		Description:        body.Description,
		Enabled:            body.Enabled,
		AllowedChannels:    body.AllowedChannels,
		AllowedModels:      body.AllowedModels,
		AllowPaygFallback:  body.AllowPaygFallback,
		DailyCostLimitNano: body.DailyCostLimitNano,
		ClearDailyCost:     body.ClearDailyCost,
		RateLimitRPM:       body.RateLimit,
		MaxRequests:        body.MaxRequests,
		GroupMultiplierBP:  body.GroupMultiplierBP,
		ClearMultiplierBP:  body.ClearMultiplierBP,
		ExpiresAt:          body.ExpiresAt,
		ClearExpiresAt:     body.ClearExpiresAt,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, updated)
}

func deleteToken(c *gin.Context) {
	id, ok := parseUintParam(c, "id")
	if !ok {
		return
	}
	if err := store.DeleteToken(id); err != nil && !errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Models ---

func listModelsAdmin(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"data": config.AllModels()})
}

func syncModels(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	result, err := modelsync.Sync(ctx, modelsync.Options{})
	if err != nil {
		if err == modelsync.ErrSyncInProgress {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "result": result})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "result": result})
		return
	}
	c.JSON(http.StatusOK, result)
}

func rebuildModels(c *gin.Context) {
	var body struct {
		Confirmation string `json:"confirmation"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "confirmation is required"})
		return
	}
	if strings.ToUpper(strings.TrimSpace(body.Confirmation)) != "REBUILD" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "type REBUILD to confirm catalog replacement"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 90*time.Second)
	defer cancel()
	result, err := modelsync.Rebuild(ctx, modelsync.Options{})
	if err != nil {
		if err == modelsync.ErrSyncInProgress {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "result": result})
			return
		}
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "result": result})
		return
	}
	c.JSON(http.StatusOK, result)
}

func upsertModel(c *gin.Context) {
	var body struct {
		ID             string                                     `json:"id"`
		Name           *string                                    `json:"name"`
		Upstream       *config.Upstream                           `json:"upstream"`
		Upstreams      *[]config.Upstream                         `json:"upstreams,omitempty"`
		UpstreamGroups *map[config.Upstream]string                `json:"upstream_groups,omitempty"`
		Targets        *map[config.Upstream]config.UpstreamTarget `json:"targets,omitempty"`
		Protocol       *config.Protocol                           `json:"protocol"`
		RealModel      *string                                    `json:"real_model"`
		Group          string                                     `json:"group"`
		ContextLen     *int                                       `json:"context_len"`
		Status         *int                                       `json:"status"`
		Priority       *int                                       `json:"priority"`
		Tags           []string                                   `json:"tags"`
		Pricing        map[string]string                          `json:"pricing"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	body.ID = strings.TrimSpace(body.ID)
	if body.ID == "" || body.Protocol == nil || *body.Protocol == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id and protocol are required"})
		return
	}
	u := config.UpstreamGo
	if body.Upstream != nil {
		u = *body.Upstream
	}
	if !config.IsValidUpstream(u) {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("unknown upstream %q (valid: go, zen, ollama)", u)})
		return
	}
	if body.Group == "" {
		body.Group = string(u)
	}
	route := config.ModelRoute{
		ID:       body.ID,
		Upstream: u,
		Protocol: *body.Protocol,
		Group:    body.Group,
		Status:   config.ModelStatusPtr(config.ModelStatusEnabled),
	}
	changed := []string{"protocol", "group"}
	if body.Upstream != nil {
		changed = append(changed, "upstream")
	}
	if body.Upstreams != nil {
		normalized, err := config.ValidateAndNormalizeUpstreams(*body.Upstreams, nil)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if body.Upstream != nil && !containsUpstream(normalized, *body.Upstream) {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("upstream %q must be included in upstreams", *body.Upstream)})
			return
		}
		route.Upstreams = normalized
		changed = append(changed, "upstreams")
	}
	if body.UpstreamGroups != nil {
		if _, err := config.ValidateAndNormalizeUpstreams(route.Upstreams, *body.UpstreamGroups); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		for k := range *body.UpstreamGroups {
			if !containsUpstream(route.Upstreams, k) {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("upstream_groups key %q must appear in upstreams", k)})
				return
			}
		}
		route.UpstreamGroups = *body.UpstreamGroups
		changed = append(changed, "upstream_groups")
	}
	if body.Targets != nil {
		for k := range *body.Targets {
			if !containsUpstream(route.Upstreams, k) {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("targets key %q must appear in upstreams", k)})
				return
			}
		}
		route.Targets = *body.Targets
		changed = append(changed, "targets")
	}
	if body.Name != nil {
		route.Name = strings.TrimSpace(*body.Name)
		changed = append(changed, "name")
	}
	if body.RealModel != nil {
		route.RealModel = strings.TrimSpace(*body.RealModel)
		changed = append(changed, "real_model")
	}
	if body.ContextLen != nil {
		route.ContextLen = *body.ContextLen
		changed = append(changed, "context_len")
	}
	if body.Status != nil {
		route.Status = config.ModelStatusPtr(*body.Status)
		changed = append(changed, "status")
	}
	if body.Priority != nil {
		route.Priority = *body.Priority
		changed = append(changed, "priority")
	}
	if body.Tags != nil {
		route.Tags = config.NormalizeModelTags(body.Tags)
		changed = append(changed, "tags")
	}
	if body.Pricing != nil {
		route.Pricing = body.Pricing
		changed = append(changed, "pricing")
	}
	route.CustomizedFields = mergeModelCustomizedFields(route.ID, nil, changed...)
	route.IsCustomized = len(route.CustomizedFields) > 0
	row := store.NewModelRouteRow(route)
	if err := store.SaveModelRoute(&row); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	route = store.ModelRouteFromRow(row)
	config.RegisterModel(route)
	c.JSON(http.StatusOK, route)
}

func updateModel(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id is required"})
		return
	}
	row, err := store.GetModelRouteByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	route := store.ModelRouteFromRow(*row)

	var body struct {
		Name           *string                                    `json:"name"`
		Upstream       *config.Upstream                           `json:"upstream"`
		Upstreams      *[]config.Upstream                         `json:"upstreams,omitempty"`
		UpstreamGroups *map[config.Upstream]string                `json:"upstream_groups,omitempty"`
		Targets        *map[config.Upstream]config.UpstreamTarget `json:"targets,omitempty"`
		Protocol       *config.Protocol                           `json:"protocol"`
		RealModel      *string                                    `json:"real_model"`
		Group          *string                                    `json:"group"`
		ContextLen     *int                                       `json:"context_len"`
		Status         *int                                       `json:"status"`
		Priority       *int                                       `json:"priority"`
		Tags           []string                                   `json:"tags"`
		Pricing        map[string]string                          `json:"pricing"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var changed []string
	if body.Name != nil {
		route.Name = strings.TrimSpace(*body.Name)
		changed = append(changed, "name")
	}
	if body.Upstream != nil {
		if !config.IsValidUpstream(*body.Upstream) {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("unknown upstream %q (valid: go, zen, ollama)", *body.Upstream)})
			return
		}
		route.Upstream = *body.Upstream
		changed = append(changed, "upstream")
	}
	if body.Upstreams != nil {
		normalized, err := config.ValidateAndNormalizeUpstreams(*body.Upstreams, nil)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if body.Upstream != nil && !containsUpstream(normalized, *body.Upstream) {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("upstream %q must be included in upstreams", *body.Upstream)})
			return
		}
		route.Upstreams = normalized
		changed = append(changed, "upstreams")
	}
	if body.UpstreamGroups != nil {
		if _, err := config.ValidateAndNormalizeUpstreams(route.Upstreams, *body.UpstreamGroups); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		for k := range *body.UpstreamGroups {
			if !containsUpstream(route.Upstreams, k) {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("upstream_groups key %q must appear in upstreams", k)})
				return
			}
		}
		route.UpstreamGroups = *body.UpstreamGroups
		changed = append(changed, "upstream_groups")
	}
	if body.Targets != nil {
		for k := range *body.Targets {
			if !containsUpstream(route.Upstreams, k) {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("targets key %q must appear in upstreams", k)})
				return
			}
		}
		route.Targets = *body.Targets
		changed = append(changed, "targets")
	}
	if body.Protocol != nil {
		route.Protocol = *body.Protocol
		changed = append(changed, "protocol")
	}
	if body.RealModel != nil {
		route.RealModel = strings.TrimSpace(*body.RealModel)
		changed = append(changed, "real_model")
	}
	if body.Group != nil {
		group := strings.TrimSpace(*body.Group)
		if group == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "group must not be empty"})
			return
		}
		route.Group = group
		if route.Targets != nil {
			if tgt, ok := route.Targets[route.Upstream]; ok {
				tgt.Group = group
				route.Targets[route.Upstream] = tgt
			}
		}
		if route.UpstreamGroups != nil {
			route.UpstreamGroups[route.Upstream] = group
		}
		changed = append(changed, "group")
	}
	if body.ContextLen != nil {
		route.ContextLen = *body.ContextLen
		changed = append(changed, "context_len")
	}
	if body.Tags != nil {
		route.Tags = config.NormalizeModelTags(body.Tags)
		changed = append(changed, "tags")
	}
	if body.Pricing != nil {
		route.Pricing = body.Pricing
		changed = append(changed, "pricing")
	}
	if body.Priority != nil {
		route.Priority = *body.Priority
		changed = append(changed, "priority")
	}
	if body.Status != nil {
		route.Status = config.ModelStatusPtr(*body.Status)
		changed = append(changed, "status")
	}
	route.CustomizedFields = mergeModelCustomizedFields(id, route.CustomizedFields, changed...)
	route.IsCustomized = route.IsCustomized || len(changed) > 0 || len(route.CustomizedFields) > 0
	nextRow := store.NewModelRouteRow(route)
	nextRow.CreatedAt = row.CreatedAt
	nextRow.LastSyncedAt = row.LastSyncedAt
	if err := store.SaveModelRoute(&nextRow); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	route = store.ModelRouteFromRow(nextRow)
	config.RegisterModel(route)
	c.JSON(http.StatusOK, route)
}

func toggleModel(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	row, err := store.GetModelRouteByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	route := store.ModelRouteFromRow(*row)
	if route.IsEnabled() {
		route.Status = config.ModelStatusPtr(config.ModelStatusDisabled)
	} else {
		route.Status = config.ModelStatusPtr(config.ModelStatusEnabled)
	}
	route.CustomizedFields = mergeModelCustomizedFields(id, route.CustomizedFields, "status")
	route.IsCustomized = true
	nextRow := store.NewModelRouteRow(route)
	nextRow.CreatedAt = row.CreatedAt
	nextRow.LastSyncedAt = row.LastSyncedAt
	if err := store.SaveModelRoute(&nextRow); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	route = store.ModelRouteFromRow(nextRow)
	config.RegisterModel(route)
	c.JSON(http.StatusOK, route)
}

func deleteModel(c *gin.Context) {
	id := c.Param("id")
	config.RemoveModel(id)
	_ = store.DeleteModelRoute(id)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func mergeModelCustomizedFields(id string, current []string, extra ...string) []string {
	fields := append([]string{}, current...)
	if id != "" {
		if row, err := store.GetModelRouteByID(id); err == nil {
			fields = append(fields, store.ModelRouteFromRow(*row).CustomizedFields...)
		}
	}
	fields = append(fields, extra...)
	return config.NormalizeCustomizedFields(fields)
}

func containsUpstream(slice []config.Upstream, target config.Upstream) bool {
	for _, u := range slice {
		if u == target {
			return true
		}
	}
	return false
}

// --- Model Mappings ---

func listModelMappingsAdmin(c *gin.Context) {
	rows, err := store.LoadModelMappings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rows})
}

func upsertModelMapping(c *gin.Context) {
	var body struct {
		SourceModel string `json:"source_model" binding:"required"`
		TargetModel string `json:"target_model" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	source := strings.TrimSpace(body.SourceModel)
	target := strings.TrimSpace(body.TargetModel)
	if source == "" || target == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "source_model and target_model are required"})
		return
	}
	row := &store.ModelMappingRow{SourceModel: source, TargetModel: target}
	if err := store.SaveModelMapping(row); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	config.RegisterModelMapping(source, target)
	c.JSON(http.StatusOK, row)
}

func deleteModelMapping(c *gin.Context) {
	source := strings.Trim(strings.TrimSpace(c.Param("source")), "/")
	if source == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "source model is required"})
		return
	}
	config.RemoveModelMapping(source)
	_ = store.DeleteModelMapping(source)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Stats & Usage ---

func stats(c *gin.Context) {
	ds, err := store.GetDashboardStats(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, ds)
}

type usageLogDTO struct {
	store.UsageLog
	ModelName string `json:"model_name"`
}

func listUsageLogs(c *gin.Context) {
	filter := store.UsageFilter{
		Model:         c.Query("model"),
		Protocol:      c.Query("protocol"),
		Channel:       c.Query("channel"),
		Token:         c.Query("token"),
		Group:         c.Query("group"),
		Status:        c.Query("status"),
		OutcomeStatus: c.Query("outcome_status"),
		BillingMode:   c.Query("billing_mode"),
		SessionIDHash: c.Query("session_id_hash"),
		Stream:        c.Query("stream"),
		QueryText:     c.Query("q"),
		Start:         parseQueryTime(c.Query("start")),
		End:           parseQueryTime(c.Query("end")),
		Page:          queryInt(c, "page", 1),
		PageSize:      queryInt(c, "page_size", 25),
		SortBy:        c.DefaultQuery("sort_by", "created_at"),
		SortOrder:     c.DefaultQuery("sort_order", "desc"),
	}
	res, err := store.QueryUsageLogs(c.Request.Context(), filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	decorated := make([]usageLogDTO, 0, len(res.Items))
	for _, item := range res.Items {
		name := item.Model
		if route, ok := config.LookupModel(item.Model); ok && route.Name != "" {
			name = route.Name
		}
		decorated = append(decorated, usageLogDTO{UsageLog: item, ModelName: name})
	}
	c.JSON(http.StatusOK, gin.H{
		"items":     decorated,
		"total":     res.Total,
		"page":      res.Page,
		"page_size": res.PageSize,
		"summary":   res.Summary,
	})
}

func getUsageAttempts(c *gin.Context) {
	reqID := strings.TrimSpace(c.Param("request_id"))
	if reqID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "request_id is required"})
		return
	}
	attempts, err := store.GetUsageLogAttempts(c.Request.Context(), reqID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": attempts})
}

// --- Helpers ---

func parseUintParam(c *gin.Context, name string) (uint, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(c.Param(name)), 10, 64)
	if err != nil || v == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid " + name})
		return 0, false
	}
	return uint(v), true
}

func queryInt(c *gin.Context, key string, fallback int) int {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return n
}

func parseQueryTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	layouts := []string{time.RFC3339, "2006-01-02", "2006-01-02 15:04:05"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func subtleEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomTokenID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
