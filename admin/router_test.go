package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/modelsync"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
)

func setupAdminTestEnv(t *testing.T) {
	t.Helper()
	config.ResetForTest(&config.Config{
		AdminPassword:             "test-strong-admin-pw",
		JWTSecret:                 "0123456789abcdef0123456789abcdef",
		AdminLoginRateLimit:       3,
		UsageRetentionDays:        30,
		UsageMaxRows:              10000,
		UsageLogQueueSize:         256,
		AllowPrivateUpstreamHosts: "127.0.0.1",
	})
	if err := store.InitForTest(""); err != nil {
		t.Fatalf("init test db: %v", err)
	}
	gin.SetMode(gin.TestMode)
	t.Cleanup(func() {
		_ = store.Close()
		config.ResetForTest(nil)
	})
}

func TestMountWithPickerBindsPickerForHealth(t *testing.T) {
	setupAdminTestEnv(t)

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	req := httptest.NewRequest(http.MethodGet, "/admin/health", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", w.Code, w.Body.String())
	}
}

func TestAdminLoginRateLimitAndProxySSRFBlocked(t *testing.T) {
	setupAdminTestEnv(t)

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/admin/login", bytes.NewBufferString(`{"password":"wrong-password"}`))
		req.RemoteAddr = "203.0.113.10:12345"
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, w.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/login", bytes.NewBufferString(`{"password":"test-strong-admin-pw"}`))
	req.RemoteAddr = "203.0.113.10:12345"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit on 4th attempt, got %d body=%s", w.Code, w.Body.String())
	}

	// SSRF proxy targeting metadata endpoint must be rejected.
	keyReq := httptest.NewRequest(http.MethodPost, "/admin/keys", bytes.NewBufferString(`{"value":"sk-test","channel":"go","proxy_url":"http://169.254.169.254:80"}`))
	keyReq.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	keyReq.Header.Set("Content-Type", "application/json")
	kw := httptest.NewRecorder()
	r.ServeHTTP(kw, keyReq)
	if kw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF rejection for metadata proxy URL, got %d body=%s", kw.Code, kw.Body.String())
	}
}

func TestUpdateKeySettingsMasksReturnedValue(t *testing.T) {
	setupAdminTestEnv(t)

	key, err := store.CreateKey(store.CreateKeyInput{
		Channel: "go",
		Value:   "original-secret-value-123",
		Label:   "old",
		Weight:  1,
	})
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	body := bytes.NewBufferString(`{"value":"new-secret-value-999","label":"new","weight":3,"proxy_url":"https://proxy.example.com:8443"}`)
	req := httptest.NewRequest(http.MethodPatch, "/admin/keys/1", body)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", w.Code, w.Body.String())
	}
	var got struct {
		Value        string `json:"value"`
		ValuePreview string `json:"value_preview"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if strings.Contains(got.Value, "new-secret-value-999") || got.Value != got.ValuePreview {
		t.Fatalf("updated key value should be masked in response: got=%q preview=%q", got.Value, got.ValuePreview)
	}

	saved, err := store.GetKeyByID(key.ID)
	if err != nil {
		t.Fatalf("GetKeyByID: %v", err)
	}
	if saved.Value != "new-secret-value-999" || saved.Label != "new" || saved.Weight != 3 || saved.ProxyURL != "https://proxy.example.com:8443" {
		t.Fatalf("key not updated cleanly: %#v", saved)
	}
}

func TestCreateTokenReturnsPlaintextOnceAndListMasksIt(t *testing.T) {
	setupAdminTestEnv(t)

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	req := httptest.NewRequest(http.MethodPost, "/admin/tokens", bytes.NewBufferString(`{"name":"once-token"}`))
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create token status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID           uint   `json:"id"`
		Token        string `json:"token"`
		TokenPreview string `json:"token_preview"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "sk-") || created.TokenPreview == "" || created.TokenPreview == created.Token {
		t.Fatalf("unexpected created token response: %+v", created)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/admin/tokens", nil)
	listReq.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	lw := httptest.NewRecorder()
	r.ServeHTTP(lw, listReq)
	if lw.Code != http.StatusOK {
		t.Fatalf("list tokens status=%d body=%s", lw.Code, lw.Body.String())
	}
	if strings.Contains(lw.Body.String(), created.Token) {
		t.Fatalf("plaintext token must NEVER be returned by GET /admin/tokens")
	}
}

func TestListTokensReturnsUsageAggregate(t *testing.T) {
	setupAdminTestEnv(t)

	tok, err := pool.CreateToken("usage-token", "", 0, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	other, err := pool.CreateToken("other-token", "", 0, nil)
	if err != nil {
		t.Fatalf("create other token: %v", err)
	}
	now := time.Now().UTC()
	rows := []store.UsageLog{
		{TokenID: tok.ID, TokenName: tok.Name, StatusCode: 200, InputTokens: 10, OutputTokens: 5, TotalTokens: 15, CreatedAt: now},
		{TokenID: tok.ID, TokenName: tok.Name, StatusCode: 200, InputTokens: 20, OutputTokens: 10, TotalTokens: 30, CreatedAt: now.Add(-10 * time.Minute)},
		{TokenID: tok.ID, TokenName: tok.Name, StatusCode: 200, InputTokens: 40, OutputTokens: 20, TotalTokens: 60, CreatedAt: now.Add(-48 * time.Hour)},
		{TokenID: other.ID, TokenName: other.Name, StatusCode: 200, InputTokens: 1, OutputTokens: 2, TotalTokens: 3, CreatedAt: now.Add(-10 * time.Minute)},
	}
	for _, row := range rows {
		if err := store.RecordUsageSync(row, nil); err != nil {
			t.Fatalf("create usage log: %v", err)
		}
	}

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	req := httptest.NewRequest(http.MethodGet, "/admin/tokens", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Data []tokenDTO `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	var got *tokenDTO
	for i := range payload.Data {
		if payload.Data[i].ID == tok.ID {
			got = &payload.Data[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("usage token not found in payload: %#v", payload.Data)
	}
	if got.TotalRequests != 3 || got.TotalTokens != 105 || got.TotalInputTokens != 70 || got.TotalOutputTokens != 35 {
		t.Fatalf("unexpected total aggregate: %#v", got)
	}
	if got.TodayRequests != 2 || got.TodayTokens != 45 {
		t.Fatalf("unexpected today aggregate: %#v", got)
	}
	if got.LastHourRequests != 2 || got.LastHourTokens != 45 {
		t.Fatalf("unexpected last-hour aggregate: %#v", got)
	}
}

func TestStatsIncludesDashboardAccountingFields(t *testing.T) {
	setupAdminTestEnv(t)

	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "enabled-key", Weight: 1}); err != nil {
		t.Fatal(err)
	}
	disabled := false
	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "disabled-key", Enabled: &disabled, Weight: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateToken(store.CreateTokenInput{RawToken: "sk-enabled", Name: "enabled"}); err != nil {
		t.Fatal(err)
	}
	dtk, _, err := store.CreateToken(store.CreateTokenInput{RawToken: "sk-disabled", Name: "disabled"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateToken(dtk.ID, store.UpdateTokenInput{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	l1, a1, w1 := int64(150_000_000), int64(140_000_000), int64(160_000_000)
	l2, a2, w2 := int64(300_000_000), int64(280_000_000), int64(320_000_000)
	l3, a3, w3 := int64(30_000_000), int64(20_000_000), int64(40_000_000)
	rows := []store.UsageLog{
		{Model: "glm-5.1", InboundProtocol: "chat", FinalChannel: "go", StatusCode: 200, DurationMs: 1000, InputTokens: 100, OutputTokens: 50, CacheReadTokens: 20, TotalTokens: 150, ListCostNano: &l1, ActualCostNano: &a1, AllowanceCostNano: &w1, CreatedAt: now},
		{Model: "glm-5.1", InboundProtocol: "chat", FinalChannel: "go", StatusCode: 200, DurationMs: 3000, InputTokens: 60, OutputTokens: 90, CacheWrite5mTokens: 15, TotalTokens: 150, ListCostNano: &l2, ActualCostNano: &a2, AllowanceCostNano: &w2, CreatedAt: now},
		{Model: "glm-5", InboundProtocol: "chat", FinalChannel: "go", StatusCode: 500, DurationMs: 2000, InputTokens: 10, OutputTokens: 20, CacheReadTokens: 5, TotalTokens: 30, ListCostNano: &l3, ActualCostNano: &a3, AllowanceCostNano: &w3, CreatedAt: now.Add(-48 * time.Hour)},
	}
	for _, row := range rows {
		if err := store.RecordUsageSync(row, nil); err != nil {
			t.Fatal(err)
		}
	}

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	req := httptest.NewRequest(http.MethodGet, "/admin/stats", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d body=%s", w.Code, w.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	assertJSONNumber(t, got, "keys", 2)
	assertJSONNumber(t, got, "enabled_keys", 1)
	assertJSONNumber(t, got, "tokens", 2)
	assertJSONNumber(t, got, "enabled_tokens", 1)
	assertJSONNumber(t, got, "today_calls", 2)
	assertJSONNumber(t, got, "total_calls", 3)
	assertJSONNumber(t, got, "today_input_tokens", 160)
	assertJSONNumber(t, got, "today_output_tokens", 140)
	assertJSONNumber(t, got, "today_cache_tokens", 20)
	assertJSONNumber(t, got, "today_cache_read_tokens", 20)
	assertJSONNumber(t, got, "today_cache_creation_tokens", 15)
	assertJSONNumber(t, got, "today_total_tokens", 300)
	assertJSONNumber(t, got, "total_input_tokens", 170)
	assertJSONNumber(t, got, "total_output_tokens", 160)
	assertJSONNumber(t, got, "total_cache_read_tokens", 25)
	assertJSONNumber(t, got, "total_cache_creation_tokens", 15)
	assertJSONNumber(t, got, "total_tokens", 330)
	assertJSONFloat(t, got, "today_total_cost", 0.45)
	assertJSONFloat(t, got, "today_actual_cost", 0.42)
	assertJSONFloat(t, got, "today_account_cost", 0.48)
	assertJSONFloat(t, got, "total_cost", 0.48)
	assertJSONFloat(t, got, "total_actual_cost", 0.44)
	assertJSONFloat(t, got, "total_account_cost", 0.52)
}

func TestModelMappingCRUDUpdatesStoreAndRuntimeConfig(t *testing.T) {
	setupAdminTestEnv(t)
	config.RegisterModelMappings(map[string]string{})

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	body := bytes.NewBufferString(`{"source_model":"gpt-5.5","target_model":"glm-51"}`)
	req := httptest.NewRequest(http.MethodPost, "/admin/model-mappings", body)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("upsert status=%d body=%s", w.Code, w.Body.String())
	}
	if got, ok := config.LookupModelMapping("gpt-5.5"); !ok || got != "glm-51" {
		t.Fatalf("runtime mapping = %q ok=%v, want glm-51 true", got, ok)
	}

	req = httptest.NewRequest(http.MethodDelete, "/admin/model-mappings/gpt-5.5", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", w.Code, w.Body.String())
	}
	if got, ok := config.LookupModelMapping("gpt-5.5"); ok {
		t.Fatalf("runtime mapping should be removed, got %q", got)
	}
}

func TestDeleteModelMappingSupportsSlashInSource(t *testing.T) {
	setupAdminTestEnv(t)
	config.RegisterModelMappings(map[string]string{})
	if err := store.SaveModelMapping(&store.ModelMappingRow{
		SourceModel: "openai/gpt-5.5",
		TargetModel: "glm-51",
	}); err != nil {
		t.Fatalf("save mapping: %v", err)
	}
	config.RegisterModelMapping("openai/gpt-5.5", "glm-51")

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	req := httptest.NewRequest(http.MethodDelete, "/admin/model-mappings/openai/gpt-5.5", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", w.Code, w.Body.String())
	}
	rows, err := store.LoadModelMappings()
	if err != nil || len(rows) != 0 {
		t.Fatalf("mapping row should be deleted: rows=%#v err=%v", rows, err)
	}
}

func TestModelPatchAndTogglePersistRuntimeConfig(t *testing.T) {
	setupAdminTestEnv(t)
	initial := config.ModelRoute{
		ID:        "editable-model",
		Name:      "Editable Model",
		Upstream:  config.UpstreamGo,
		Protocol:  config.ProtocolChat,
		RealModel: "editable-model",
		Group:     "go",
		Status:    config.ModelStatusPtr(config.ModelStatusEnabled),
	}
	row := store.NewModelRouteRow(initial)
	if err := store.SaveModelRoute(&row); err != nil {
		t.Fatalf("save model: %v", err)
	}
	config.ReplaceModels([]config.ModelRoute{initial})
	defer config.ReplaceModels(nil)

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	body := bytes.NewBufferString(`{"name":"Admin Name","group":"premium-go","context_len":32000,"priority":7,"tags":["code","reasoning"]}`)
	req := httptest.NewRequest(http.MethodPatch, "/admin/models/editable-model", body)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", w.Code, w.Body.String())
	}

	route, ok := config.LookupModel("editable-model")
	if !ok || route.Name != "Admin Name" || route.Group != "premium-go" || route.ContextLen != 32000 || route.Priority != 7 {
		t.Fatalf("runtime route not patched cleanly: ok=%v %#v", ok, route)
	}

	req = httptest.NewRequest(http.MethodPost, "/admin/models/editable-model/toggle", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("toggle status=%d body=%s", w.Code, w.Body.String())
	}
	route, _ = config.LookupModel("editable-model")
	if route.IsEnabled() || !config.IsModelFieldCustomized(route, "status") {
		t.Fatalf("model should be disabled & protected: %#v", route)
	}
}

func TestAdminCreatedUpstreamConfigSurvivesSync(t *testing.T) {
	setupAdminTestEnv(t)
	config.ReplaceModels(nil)

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	body := bytes.NewBufferString(`{"id":"test-model","protocol":"chat","upstream":"ollama","upstreams":["ollama","go"]}`)
	req := httptest.NewRequest(http.MethodPost, "/admin/models", body)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("create model: status=%d body=%s", w.Code, w.Body.String())
	}

	opencodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"test-model"}]}`))
	}))
	defer opencodeSrv.Close()
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer ollamaSrv.Close()
	openrouterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer openrouterSrv.Close()

	_, err := modelsync.Sync(context.Background(), modelsync.Options{
		OpenCodeModelsURL:   opencodeSrv.URL,
		OllamaModelsURL:     ollamaSrv.URL,
		OpenRouterModelsURL: openrouterSrv.URL,
		Now:                 func() time.Time { return time.Unix(100, 0) },
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}

	got, ok := config.LookupModel("test-model")
	if !ok || got.Upstream != config.UpstreamOllama || len(got.Upstreams) != 2 {
		t.Fatalf("customized upstream overwritten: ok=%v %+v", ok, got)
	}
}

func assertJSONNumber(t *testing.T, payload map[string]any, key string, want float64) {
	t.Helper()
	got, ok := payload[key].(float64)
	if !ok {
		t.Fatalf("%s missing or not numeric: %#v", key, payload[key])
	}
	if got != want {
		t.Fatalf("%s = %v, want %v", key, got, want)
	}
}

func assertJSONFloat(t *testing.T, payload map[string]any, key string, want float64) {
	t.Helper()
	got, ok := payload[key].(float64)
	if !ok {
		t.Fatalf("%s missing or not numeric: %#v", key, payload[key])
	}
	if diff := got - want; diff < -0.000001 || diff > 0.000001 {
		t.Fatalf("%s = %v, want %v", key, got, want)
	}
}

func signedAdminToken(t *testing.T) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"role": "admin",
		"iss":  "opencode-go",
		"aud":  "admin",
		"iat":  now.Unix(),
		"exp":  now.Add(time.Hour).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(config.Get().JWTSecret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func signTokenWithClaimsAndAlg(t *testing.T, alg jwt.SigningMethod, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(alg, claims)
	signed, err := tok.SignedString([]byte(config.Get().JWTSecret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func validAdminClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"role": "admin",
		"iss":  "opencode-go",
		"aud":  "admin",
		"iat":  now.Unix(),
		"exp":  now.Add(time.Hour).Unix(),
	}
}

func assertTokenRejected(t *testing.T, token string, label string) {
	t.Helper()
	setupAdminTestEnv(t)

	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	req := httptest.NewRequest(http.MethodGet, "/admin/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("%s: status = %d, want 401; body=%s", label, w.Code, w.Body.String())
	}
}

func TestP1_2_JWTValidation(t *testing.T) {
	setupAdminTestEnv(t)

	assertTokenRejected(t, signTokenWithClaimsAndAlg(t, jwt.SigningMethodHS384, validAdminClaims()), "hs384")
	assertTokenRejected(t, signTokenWithClaimsAndAlg(t, jwt.SigningMethodHS512, validAdminClaims()), "hs512")

	c1 := validAdminClaims()
	c1["iss"] = "evil-issuer"
	assertTokenRejected(t, signTokenWithClaimsAndAlg(t, jwt.SigningMethodHS256, c1), "badiss")

	c2 := validAdminClaims()
	c2["aud"] = "not-admin"
	assertTokenRejected(t, signTokenWithClaimsAndAlg(t, jwt.SigningMethodHS256, c2), "badaud")

	c3 := validAdminClaims()
	delete(c3, "iat")
	assertTokenRejected(t, signTokenWithClaimsAndAlg(t, jwt.SigningMethodHS256, c3), "noiat")

	c4 := validAdminClaims()
	delete(c4, "exp")
	assertTokenRejected(t, signTokenWithClaimsAndAlg(t, jwt.SigningMethodHS256, c4), "noexp")
}

func TestAdminRefreshAllQuotas(t *testing.T) {
	setupAdminTestEnv(t)

	usageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/usage" {
			t.Fatalf("unexpected usage path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer sk-go-quota-1" {
			t.Fatalf("missing bearer token, got %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"plan": "go",
			"usage": {
				"rolling": {"status": "ok", "percent": 18.5, "resetsAt": "2026-12-03T00:00:00Z"},
				"weekly": {"status": "ok", "percent": 10.0, "resetsAt": "2026-12-07T00:00:00Z"},
				"monthly": {"status": "ok", "percent": 4.0, "resetsAt": "2027-01-01T00:00:00Z"}
			}
		}`))
	}))
	defer usageSrv.Close()

	cfg := *config.Get()
	cfg.GoBaseURL = usageSrv.URL
	cfg.AllowPrivateUpstreamHosts = "127.0.0.1"
	config.ResetForTest(&cfg)

	if _, err := store.CreateKey(store.CreateKeyInput{
		Channel: "go",
		Value:   "sk-go-quota-1",
		Label:   "quota-test",
		Weight:  1,
	}); err != nil {
		t.Fatalf("create key: %v", err)
	}
	p := pool.NewPicker()

	r := gin.New()
	MountWithPicker(r.Group("/admin"), p)

	unauthReq := httptest.NewRequest(http.MethodPost, "/admin/keys/quota/refresh-all", nil)
	unauthW := httptest.NewRecorder()
	r.ServeHTTP(unauthW, unauthReq)
	if unauthW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without JWT, got %d", unauthW.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/keys/quota/refresh-all", nil)
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh-all status=%d body=%s", w.Code, w.Body.String())
	}

	var payload struct {
		Checked int                     `json:"checked"`
		Results []pool.QuotaCheckResult `json:"results"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload.Checked != 1 || len(payload.Results) != 1 || payload.Results[0].Channel != "go" || payload.Results[0].Expired || payload.Results[0].Error != nil {
		t.Fatalf("unexpected refresh-all result: %+v", payload)
	}

	keys, err := store.ListKeys("go")
	if err != nil || len(keys) != 1 {
		t.Fatalf("list keys: len=%d err=%v", len(keys), err)
	}
	if keys[0].PlanTier != "go" || keys[0].RollingPct == nil || *keys[0].RollingPct != 18.5 {
		t.Fatalf("quota snapshot not persisted cleanly: %+v", keys[0])
	}
}

func TestAdminPlaygroundChatAndGeminiPassthrough(t *testing.T) {
	setupAdminTestEnv(t)

	var (
		seenChatAuth, seenChatAPIKey, seenChatSession              string
		seenMsgAuth, seenMsgAPIKey, seenMsgVersion, seenMsgSession string
		seenGoogAuth, seenGoogKey, seenGoogSession                 string
		seenOllamaAuth, seenOllamaSession                          string
	)
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/go/v1/chat/completions":
			seenChatAuth = r.Header.Get("Authorization")
			seenChatAPIKey = r.Header.Get("x-api-key")
			seenChatSession = r.Header.Get("x-opencode-session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"choices": [{
					"message": {
						"role": "assistant",
						"content": "<script>alert('xss')</script>pong",
						"reasoning_content": "brief step"
					}
				}],
				"usage": {"prompt_tokens": 5, "completion_tokens": 4}
			}`))
		case "/go/v1/messages":
			seenMsgAuth = r.Header.Get("Authorization")
			seenMsgAPIKey = r.Header.Get("x-api-key")
			seenMsgVersion = r.Header.Get("anthropic-version")
			seenMsgSession = r.Header.Get("x-opencode-session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"content": [{"type": "text", "text": "msg-ok"}],
				"usage": {"input_tokens": 4, "output_tokens": 2}
			}`))
		case "/go/v1beta/models/gemini-2.5-pro:generateContent":
			seenGoogAuth = r.Header.Get("Authorization")
			seenGoogKey = r.Header.Get("x-goog-api-key")
			seenGoogSession = r.Header.Get("x-opencode-session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"candidates": [{
					"content": {
						"parts": [{"text": "gem-ok"}]
					}
				}],
				"usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2}
			}`))
		case "/ollama/v1/chat/completions":
			seenOllamaAuth = r.Header.Get("Authorization")
			seenOllamaSession = r.Header.Get("x-opencode-session")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream plain text failure"))
		default:
			t.Fatalf("unexpected upstream path: %s", r.URL.Path)
		}
	}))
	defer upstreamSrv.Close()

	cfg := *config.Get()
	cfg.GoBaseURL = upstreamSrv.URL + "/go"
	cfg.OllamaBaseURL = upstreamSrv.URL + "/ollama"
	cfg.AllowPrivateUpstreamHosts = "127.0.0.1"
	config.ResetForTest(&cfg)

	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "go", Value: "go-secret", Weight: 1}); err != nil {
		t.Fatalf("create go key: %v", err)
	}
	if _, err := store.CreateKey(store.CreateKeyInput{Channel: "ollama", Value: "ollama-secret", Weight: 1}); err != nil {
		t.Fatalf("create ollama key: %v", err)
	}

	routes := []config.ModelRoute{
		{
			ID:        "glm-5.1",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo},
			Protocol:  config.ProtocolChat,
			RealModel: "glm-5.1",
			Group:     "go",
			Status:    config.ModelStatusPtr(config.ModelStatusEnabled),
		},
		{
			ID:        "minimax-m2.5",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo},
			Protocol:  config.ProtocolMessages,
			RealModel: "minimax-m2.5",
			Group:     "go",
			Status:    config.ModelStatusPtr(config.ModelStatusEnabled),
		},
		{
			ID:        "gemini-2.5-pro",
			Upstream:  config.UpstreamGo,
			Upstreams: []config.Upstream{config.UpstreamGo},
			Protocol:  config.ProtocolGenerateContent,
			RealModel: "gemini-2.5-pro",
			Group:     "go",
			Status:    config.ModelStatusPtr(config.ModelStatusEnabled),
		},
		{
			ID:        "ollama-plain-err",
			Upstream:  config.UpstreamOllama,
			Upstreams: []config.Upstream{config.UpstreamOllama},
			Protocol:  config.ProtocolChat,
			RealModel: "ollama-plain-err",
			Group:     "ollama",
			Status:    config.ModelStatusPtr(config.ModelStatusEnabled),
		},
	}
	config.ReplaceModels(routes)
	defer config.ReplaceModels(nil)

	p := pool.NewPicker()

	r := gin.New()
	MountWithPicker(r.Group("/admin"), p)

	unauthReq := httptest.NewRequest(http.MethodPost, "/admin/playground/chat", bytes.NewBufferString(`{"model":"glm-5.1","prompt":"hi"}`))
	unauthW := httptest.NewRecorder()
	r.ServeHTTP(unauthW, unauthReq)
	if unauthW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without JWT, got %d", unauthW.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/playground/chat", bytes.NewBufferString(`{"model":"glm-5.1","protocol":"chat","prompt":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("playground chat status=%d body=%s", w.Code, w.Body.String())
	}
	if seenChatAuth != "Bearer go-secret" || seenChatAPIKey != "" || seenChatSession != "admin-playground" {
		t.Fatalf("unexpected chat headers: auth=%q x-api-key=%q session=%q", seenChatAuth, seenChatAPIKey, seenChatSession)
	}
	if !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("unexpected content-type: %s", w.Header().Get("Content-Type"))
	}
	if strings.Contains(w.Body.String(), "<script>") {
		t.Fatalf("expected HTML escaping in JSON response body, got %s", w.Body.String())
	}
	var chatOut map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &chatOut); err != nil {
		t.Fatalf("decode chatOut: %v", err)
	}
	if chatOut["channel"] != "go" || chatOut["text"] != "<script>alert('xss')</script>pong" || chatOut["reasoning"] != "brief step" {
		t.Fatalf("unexpected chatOut: %+v", chatOut)
	}

	msgReq := httptest.NewRequest(http.MethodPost, "/admin/playground/chat", bytes.NewBufferString(`{"model":"minimax-m2.5","channel":"go","protocol":"messages","prompt":"hi"}`))
	msgReq.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	msgReq.Header.Set("Content-Type", "application/json")
	msgW := httptest.NewRecorder()
	r.ServeHTTP(msgW, msgReq)
	if msgW.Code != http.StatusOK {
		t.Fatalf("playground messages status=%d body=%s", msgW.Code, msgW.Body.String())
	}
	if seenMsgAuth != "" || seenMsgAPIKey != "go-secret" || seenMsgVersion != "2023-06-01" || seenMsgSession != "admin-playground" {
		t.Fatalf("unexpected messages headers: auth=%q x-api-key=%q version=%q session=%q", seenMsgAuth, seenMsgAPIKey, seenMsgVersion, seenMsgSession)
	}

	gemReq := httptest.NewRequest(http.MethodPost, "/admin/playground/chat", bytes.NewBufferString(`{"model":"gemini-2.5-pro","channel":"go","protocol":"generate-content","prompt":"hello"}`))
	gemReq.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	gemReq.Header.Set("Content-Type", "application/json")
	gemW := httptest.NewRecorder()
	r.ServeHTTP(gemW, gemReq)
	if gemW.Code != http.StatusOK {
		t.Fatalf("playground gemini status=%d body=%s", gemW.Code, gemW.Body.String())
	}
	if seenGoogAuth != "" || seenGoogKey != "go-secret" || seenGoogSession != "admin-playground" {
		t.Fatalf("expected gemini headers injected, got auth=%q key=%q session=%q", seenGoogAuth, seenGoogKey, seenGoogSession)
	}
	var gemOut map[string]any
	if err := json.Unmarshal(gemW.Body.Bytes(), &gemOut); err != nil {
		t.Fatalf("decode gemOut: %v", err)
	}
	if gemOut["channel"] != "go" || gemOut["upstream_protocol"] != "generate-content" || gemOut["text"] != "gem-ok" {
		t.Fatalf("unexpected gemOut: %+v", gemOut)
	}

	ollamaReq := httptest.NewRequest(http.MethodPost, "/admin/playground/chat", bytes.NewBufferString(`{"model":"ollama-plain-err","channel":"ollama","protocol":"chat","prompt":"hello"}`))
	ollamaReq.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	ollamaReq.Header.Set("Content-Type", "application/json")
	ollamaW := httptest.NewRecorder()
	r.ServeHTTP(ollamaW, ollamaReq)
	if ollamaW.Code != http.StatusOK {
		t.Fatalf("playground ollama error status=%d body=%s", ollamaW.Code, ollamaW.Body.String())
	}
	if seenOllamaAuth != "Bearer ollama-secret" || seenOllamaSession != "" {
		t.Fatalf("unexpected ollama headers: auth=%q session=%q", seenOllamaAuth, seenOllamaSession)
	}
	var ollamaOut map[string]any
	if err := json.Unmarshal(ollamaW.Body.Bytes(), &ollamaOut); err != nil {
		t.Fatalf("decode ollamaOut: %v", err)
	}
	if ollamaOut["error"] != "upstream plain text failure" {
		t.Fatalf("expected raw non-JSON error text preserved, got %+v", ollamaOut)
	}
	// Playground upstream errors must NOT poison production key fail counts or cooldowns.
	ollamaKeys, err := store.ListKeys("ollama")
	if err != nil || len(ollamaKeys) != 1 {
		t.Fatalf("list ollama keys: len=%d err=%v", len(ollamaKeys), err)
	}
	if ollamaKeys[0].FailCount != 0 || ollamaKeys[0].CooldownUntil != nil {
		t.Fatalf("expected playground error not to poison production key, got fail_count=%d cooldown=%v",
			ollamaKeys[0].FailCount, ollamaKeys[0].CooldownUntil)
	}

	// Explicit channel not configured for model must return 400 Bad Request.
	badChanReq := httptest.NewRequest(http.MethodPost, "/admin/playground/chat", bytes.NewBufferString(`{"model":"glm-5.1","channel":"ollama","prompt":"hello"}`))
	badChanReq.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	badChanReq.Header.Set("Content-Type", "application/json")
	badChanW := httptest.NewRecorder()
	r.ServeHTTP(badChanW, badChanReq)
	if badChanW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unconfigured playground channel, got %d body=%s", badChanW.Code, badChanW.Body.String())
	}
}

func TestAdminTokenClearExpiresAt(t *testing.T) {
	setupAdminTestEnv(t)
	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	exp := time.Now().UTC().Add(24 * time.Hour)
	tk, _, err := store.CreateToken(store.CreateTokenInput{
		Name:      "exp-tok",
		ExpiresAt: &exp,
	})
	if err != nil || tk.ExpiresAt == nil {
		t.Fatalf("create token with expiry failed: tk=%+v err=%v", tk, err)
	}

	req := httptest.NewRequest(http.MethodPatch, "/admin/tokens/"+string(rune('0'+tk.ID)), bytes.NewBufferString(`{"clear_expires_at":true}`))
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("clear_expires_at status=%d body=%s", w.Code, w.Body.String())
	}
	got, err := store.GetTokenByID(tk.ID)
	if err != nil || got.ExpiresAt != nil {
		t.Fatalf("expected expires_at cleared cleanly, got %+v err=%v", got, err)
	}
}

func TestAdminModelPatchShrinkUpstreamsPrunesTargets(t *testing.T) {
	setupAdminTestEnv(t)
	r := gin.New()
	MountWithPicker(r.Group("/admin"), pool.NewPicker())

	row := store.NewModelRouteRow(config.ModelRoute{
		ID:        "dual-model",
		Name:      "Dual Model",
		Upstream:  config.UpstreamOllama,
		Upstreams: []config.Upstream{config.UpstreamGo, config.UpstreamOllama},
		Protocol:  config.ProtocolChat,
		RealModel: "dual-model",
		Group:     "ollama",
		Targets: map[config.Upstream]config.UpstreamTarget{
			config.UpstreamGo:     {RealModel: "dual-model", Protocol: config.ProtocolChat, Group: "go"},
			config.UpstreamOllama: {RealModel: "dual-model", Protocol: config.ProtocolChat, Group: "ollama"},
		},
		Status: config.ModelStatusPtr(config.ModelStatusEnabled),
	})
	if err := store.SaveModelRoute(&row); err != nil {
		t.Fatalf("seed dual-model: %v", err)
	}

	req := httptest.NewRequest(http.MethodPatch, "/admin/models/dual-model", bytes.NewBufferString(`{"upstreams":["go"]}`))
	req.Header.Set("Authorization", "Bearer "+signedAdminToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("patch dual-model status=%d body=%s", w.Code, w.Body.String())
	}
	got, ok := config.LookupModel("dual-model")
	if !ok {
		t.Fatal("dual-model missing from registry")
	}
	if err := config.ValidateModelRoute(got); err != nil {
		t.Fatalf("expected valid route after shrinking upstreams, got: %v", err)
	}
	if got.Upstream != config.UpstreamGo || len(got.Upstreams) != 1 || got.Upstreams[0] != config.UpstreamGo {
		t.Fatalf("expected primary+upstreams switched to go, got upstream=%s upstreams=%v", got.Upstream, got.Upstreams)
	}
	if _, hasOllama := got.Targets[config.UpstreamOllama]; hasOllama {
		t.Fatalf("expected ollama target pruned, got %+v", got.Targets)
	}
}
