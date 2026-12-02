package modelsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/store"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
)

const maxCatalogResponseBytes = 16 << 20 // 16 MiB

var (
	ErrSyncInProgress = errors.New("model catalog sync already in progress")
	syncMu            sync.Mutex
)

// Options overrides upstream endpoints for tests or manual triggers.
type Options struct {
	GoModelsURL       string
	ZenModelsURL      string
	OllamaModelsURL   string
	OpenCodeModelsURL string // legacy test alias -> GoModelsURL
	OpenRouterModelsURL string // legacy unused option retained for signature compat
	Now               func() time.Time
}

// Result summarizes one catalog sync or rebuild run.
type Result struct {
	OpenCodeCount   int      `json:"opencode_count"`
	GoCount         int      `json:"go_count"`
	ZenCount        int      `json:"zen_count"`
	OllamaCount     int      `json:"ollama_count"`
	MatchedCount    int      `json:"matched_count"`
	CreatedCount    int      `json:"created_count"`
	UpdatedCount    int      `json:"updated_count"`
	UnchangedCount  int      `json:"unchanged_count"`
	DeletedCount    int      `json:"deleted_count"`
	DisabledCount   int      `json:"disabled_count"`
	SkippedCount    int      `json:"skipped_count"`
	TotalCount      int      `json:"total_count"`
	Warnings        []string `json:"warnings,omitempty"`
}

// StartBackground launches periodic model synchronization until ctx is canceled.
func StartBackground(ctx context.Context, interval time.Duration, opts Options, onDone func(Result, error)) {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
				res, err := Sync(syncCtx, opts)
				cancel()
				if onDone != nil {
					onDone(res, err)
				}
			}
		}
	}()
}

// Sync incrementally synchronizes OpenCode Go, OpenCode Zen, and Ollama catalogs
// while preserving admin customizations and surviving partial source failures.
func Sync(ctx context.Context, opts Options) (Result, error) {
	return runSync(ctx, opts, false)
}

// Rebuild fetches fresh catalogs and replaces non-customized routes cleanly.
func Rebuild(ctx context.Context, opts Options) (Result, error) {
	return runSync(ctx, opts, true)
}

func runSync(ctx context.Context, opts Options, replaceAll bool) (Result, error) {
	if !syncMu.TryLock() {
		return Result{}, ErrSyncInProgress
	}
	defer syncMu.Unlock()

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	goURL, zenURL, ollamaURL := resolveCatalogURLs(opts)

	var (
		goModels     []openCodeCatalogModel
		zenModels    []openCodeCatalogModel
		ollamaModels []ollamaTagModel
		goOK         bool
		zenOK        bool
		ollamaOK     bool
		res          Result
	)

	if goURL != "" {
		var err error
		goModels, err = fetchOpenCodeCatalog(ctx, goURL)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("opencode go sync failed: %v", err))
			_ = store.SaveSyncState(store.SyncStateRow{Source: "opencode_go", LastSyncAt: &now, LastStatus: "error", LastError: err.Error()})
		} else {
			goOK = true
			res.GoCount = len(goModels)
			_ = store.SaveSyncState(store.SyncStateRow{Source: "opencode_go", LastSyncAt: &now, LastStatus: "ok", ModelCount: len(goModels)})
		}
	}

	if zenURL != "" {
		var err error
		zenModels, err = fetchOpenCodeCatalog(ctx, zenURL)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("opencode zen sync failed: %v", err))
			_ = store.SaveSyncState(store.SyncStateRow{Source: "opencode_zen", LastSyncAt: &now, LastStatus: "error", LastError: err.Error()})
		} else {
			zenOK = true
			res.ZenCount = len(zenModels)
			_ = store.SaveSyncState(store.SyncStateRow{Source: "opencode_zen", LastSyncAt: &now, LastStatus: "ok", ModelCount: len(zenModels)})
		}
	}

	if ollamaURL != "" {
		var err error
		ollamaModels, err = fetchOllamaCatalog(ctx, ollamaURL)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("ollama sync failed: %v", err))
			_ = store.SaveSyncState(store.SyncStateRow{Source: "ollama", LastSyncAt: &now, LastStatus: "error", LastError: err.Error()})
		} else {
			ollamaOK = true
			res.OllamaCount = len(ollamaModels)
			_ = store.SaveSyncState(store.SyncStateRow{Source: "ollama", LastSyncAt: &now, LastStatus: "ok", ModelCount: len(ollamaModels)})
		}
	}

	if !goOK && !zenOK && !ollamaOK {
		return res, fmt.Errorf("all configured model catalog sources failed: %s", strings.Join(res.Warnings, "; "))
	}
	res.OpenCodeCount = res.GoCount + res.ZenCount

	mergedByID, skipped, mergeWarnings := mergeCatalogSources(goModels, zenModels, ollamaModels, &res)
	res.SkippedCount = skipped
	res.Warnings = append(res.Warnings, mergeWarnings...)

	existingRows, err := store.LoadModelRoutes()
	if err != nil {
		return res, fmt.Errorf("load existing routes: %w", err)
	}
	existingByID := make(map[string]store.ModelRouteRow, len(existingRows))
	for _, r := range existingRows {
		existingByID[r.ID] = r
	}

	if replaceAll {
		nextRows := make([]store.ModelRouteRow, 0, len(mergedByID))
		for _, id := range sortedMapKeys(mergedByID) {
			agg := mergedByID[id]
			route := buildRouteFromAggregated(agg, existingByID[id], false, true, &now)
			nextRows = append(nextRows, store.NewModelRouteRow(route))
			res.CreatedCount++
		}
		if err := store.ReplaceModelRoutes(nextRows); err != nil {
			return res, fmt.Errorf("replace model routes: %w", err)
		}
		res.DeletedCount = len(existingRows)
		res.TotalCount = len(nextRows)
		refreshRuntimeRoutes(nextRows)
		return res, nil
	}

	// Incremental merge: preserve missing sources when a source failed, protect admin edits.
	seenIDs := make(map[string]bool, len(mergedByID)+len(existingRows))
	for _, id := range sortedMapKeys(mergedByID) {
		seenIDs[id] = true
		agg := mergedByID[id]
		existingRow, existed := existingByID[id]

		// If existing route had channels whose sync failed in this run, retain their targets/upstreams.
		mergedAgg := retainFailedSourceChannels(agg, existingRow, existed, goOK, zenOK, ollamaOK)
		route := buildRouteFromAggregated(mergedAgg, existingRow, existed, true, &now)
		nextRow := store.NewModelRouteRow(route)
		if existed {
			nextRow.CreatedAt = existingRow.CreatedAt
			if !modelRouteContentChanged(existingRow, nextRow) {
				res.UnchangedCount++
				continue
			}
			res.UpdatedCount++
		} else {
			res.CreatedCount++
		}
		if err := store.SaveModelRoute(&nextRow); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("save route %s: %v", id, err))
			continue
		}
	}

	// Reconcile routes present in DB that were not returned by successful upstream syncs.
	for _, existingRow := range existingRows {
		if seenIDs[existingRow.ID] {
			continue
		}
		route := store.ModelRouteFromRow(existingRow)
		surviving := make([]config.Upstream, 0, len(route.Upstreams))
		for _, u := range route.Upstreams {
			if upstreamFetchFailed(u, goOK, zenOK, ollamaOK) {
				surviving = append(surviving, u)
			}
		}
		if len(surviving) == 0 && len(route.Upstreams) > 0 && !config.IsModelFieldCustomized(route, "upstreams") {
			// Every upstream that served this model succeeded and dropped it.
			if !config.IsModelFieldCustomized(route, "status") && route.IsEnabled() {
				route.Status = config.ModelStatusPtr(config.ModelStatusDisabled)
				route.Upstreams = []config.Upstream{}
				nextRow := store.NewModelRouteRow(route)
				nextRow.CreatedAt = existingRow.CreatedAt
				if err := store.SaveModelRoute(&nextRow); err == nil {
					res.DisabledCount++
				}
			}
			continue
		}
		if len(surviving) != len(route.Upstreams) && !config.IsModelFieldCustomized(route, "upstreams") && len(surviving) > 0 {
			route.Upstreams = surviving
			if !containsUpstream(surviving, route.Upstream) && !config.IsModelFieldCustomized(route, "upstream") {
				route.Upstream = surviving[0]
				route.Group = route.ResolveUpstreamGroup(route.Upstream)
			}
			nextRow := store.NewModelRouteRow(route)
			nextRow.CreatedAt = existingRow.CreatedAt
			_ = store.SaveModelRoute(&nextRow)
			res.UpdatedCount++
		}
	}

	finalRows, err := store.LoadModelRoutes()
	if err != nil {
		return res, err
	}
	res.TotalCount = len(finalRows)
	refreshRuntimeRoutes(finalRows)
	return res, nil
}

func resolveCatalogURLs(opts Options) (goURL, zenURL, ollamaURL string) {
	cfg := config.Get()
	customSupplied := opts.GoModelsURL != "" || opts.OpenCodeModelsURL != "" || opts.ZenModelsURL != "" || opts.OllamaModelsURL != ""
	if !customSupplied {
		if cfg.GoBaseURL != "" {
			goURL = strings.TrimRight(cfg.GoBaseURL, "/") + "/v1/models"
		}
		if cfg.ZenBaseURL != "" {
			zenURL = strings.TrimRight(cfg.ZenBaseURL, "/") + "/v1/models"
		}
		if cfg.OllamaBaseURL != "" {
			ollamaURL = strings.TrimRight(cfg.OllamaBaseURL, "/") + "/api/tags"
		}
		return goURL, zenURL, ollamaURL
	}
	goURL = strings.TrimSpace(opts.GoModelsURL)
	if goURL == "" {
		goURL = strings.TrimSpace(opts.OpenCodeModelsURL)
	}
	zenURL = strings.TrimSpace(opts.ZenModelsURL)
	ollamaURL = strings.TrimSpace(opts.OllamaModelsURL)
	return goURL, zenURL, ollamaURL
}

func refreshRuntimeRoutes(rows []store.ModelRouteRow) {
	routes := make([]config.ModelRoute, 0, len(rows))
	for _, r := range rows {
		routes = append(routes, store.ModelRouteFromRow(r))
	}
	config.ReplaceModels(routes)
}

// --- OpenCode & Ollama DTOs and Fetchers ---

type openCodeAPISpec struct {
	BaseURL       string                      `json:"base_url"`
	Compatibility *config.TargetCompatibility `json:"compatibility,omitempty"`
	Capabilities  json.RawMessage             `json:"capabilities,omitempty"`
}

type openCodeLimit struct {
	Context int `json:"context"`
	Input   int `json:"input"`
	Output  int `json:"output"`
}

type openCodeModalities struct {
	Input  []string `json:"input"`
	Output []string `json:"output"`
}

type openCodeCapabilities struct {
	Tools struct {
		Supported bool `json:"supported"`
	} `json:"tools"`
	Reasoning struct {
		Supported bool `json:"supported"`
	} `json:"reasoning"`
	StructuredOutput bool `json:"structured_output"`
}

type openCodeCatalogModel struct {
	ID             string                     `json:"id"`
	Name           string                     `json:"name"`
	CanonicalID    string                     `json:"canonical_id"`
	Type           string                     `json:"type"`
	Description    string                     `json:"description"`
	Knowledge      string                     `json:"knowledge"`
	Modalities     json.RawMessage            `json:"modalities"`
	Capabilities   json.RawMessage            `json:"capabilities"`
	Limit          openCodeLimit              `json:"limit"`
	Cost           json.RawMessage            `json:"cost"`
	Go             json.RawMessage            `json:"go"`
	API            map[string]openCodeAPISpec `json:"api"`
	RecommendedAPI string                     `json:"recommended_api"`
}

type ollamaTagModel struct {
	Name string `json:"name"`
}

func fetchOpenCodeCatalog(ctx context.Context, rawURL string) ([]openCodeCatalogModel, error) {
	body, err := fetchJSONWithGuard(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Data []openCodeCatalogModel `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode opencode catalog: %w", err)
	}
	return payload.Data, nil
}

func fetchOllamaCatalog(ctx context.Context, rawURL string) ([]ollamaTagModel, error) {
	body, err := fetchJSONWithGuard(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Models []ollamaTagModel `json:"models"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode ollama tags: %w", err)
	}
	return payload.Models, nil
}

func fetchJSONWithGuard(ctx context.Context, rawURL string) ([]byte, error) {
	if _, err := upstream.ValidateUpstreamURL(rawURL); err != nil {
		return nil, fmt.Errorf("url blocked by netguard: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	ua := strings.TrimSpace(config.Get().GatewayUA)
	if ua == "" {
		ua = "opencode-go-gateway/2.0"
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json")

	resp, err := upstream.NewClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCatalogResponseBytes {
		return nil, errors.New("model catalog exceeds 16 MiB size cap")
	}
	return raw, nil
}

// --- Merging & Canonical Consistency ---

type aggregatedModel struct {
	ID              string
	Name            string
	CanonicalID     string
	ModelType       string
	Description     string
	KnowledgeCutoff string
	ContextLen      int
	InputLimit      int
	OutputLimit     int
	CapabilitiesRaw string
	CostRaw         string
	ModalitiesRaw   string
	GoLimitsRaw     string
	RawMetadata     string
	Tags            []string
	Channels        []config.Upstream
	Targets         map[config.Upstream]config.UpstreamTarget
}

func mergeCatalogSources(goModels, zenModels []openCodeCatalogModel, ollamaModels []ollamaTagModel, res *Result) (map[string]*aggregatedModel, int, []string) {
	out := make(map[string]*aggregatedModel)
	var warnings []string
	skipped := 0

	addOpenCode := func(ch config.Upstream, list []openCodeCatalogModel) {
		for _, m := range list {
			id := strings.TrimSpace(m.ID)
			if id == "" {
				continue
			}
			mType := normalizeModelType(m.Type)
			if !isSupportedModelType(mType) {
				skipped++
				continue
			}
			tgt, ok := buildOpenCodeTarget(ch, m)
			if !ok {
				skipped++
				continue
			}
			rawMeta, _ := json.Marshal(m)

			agg, exists := out[id]
			if !exists {
				out[id] = &aggregatedModel{
					ID:              id,
					Name:            nonEmptyStr(strings.TrimSpace(m.Name), id),
					CanonicalID:     strings.TrimSpace(m.CanonicalID),
					ModelType:       mType,
					Description:     strings.TrimSpace(m.Description),
					KnowledgeCutoff: strings.TrimSpace(m.Knowledge),
					ContextLen:      m.Limit.Context,
					InputLimit:      m.Limit.Input,
					OutputLimit:     m.Limit.Output,
					CapabilitiesRaw: rawJSONString(m.Capabilities),
					CostRaw:         rawJSONString(m.Cost),
					ModalitiesRaw:   rawJSONString(m.Modalities),
					GoLimitsRaw:     rawJSONString(m.Go),
					RawMetadata:     string(rawMeta),
					Tags:            deriveOpenCodeTags(mType, m),
					Channels:        []config.Upstream{ch},
					Targets:         map[config.Upstream]config.UpstreamTarget{ch: tgt},
				}
				continue
			}

			// Canonical / model_type conflict guard before multi-channel merge!
			if agg.CanonicalID != "" && m.CanonicalID != "" && !strings.EqualFold(agg.CanonicalID, strings.TrimSpace(m.CanonicalID)) {
				warnings = append(warnings, fmt.Sprintf("skipped merging %s channel into %q: canonical_id mismatch (%q vs %q)", ch, id, agg.CanonicalID, m.CanonicalID))
				continue
			}
			if agg.ModelType != "" && mType != "" && agg.ModelType != mType {
				warnings = append(warnings, fmt.Sprintf("skipped merging %s channel into %q: model_type mismatch (%q vs %q)", ch, id, agg.ModelType, mType))
				continue
			}

			if !containsUpstream(agg.Channels, ch) {
				agg.Channels = append(agg.Channels, ch)
				res.MatchedCount++
			}
			agg.Targets[ch] = tgt
			if agg.ContextLen == 0 {
				agg.ContextLen = m.Limit.Context
			}
			if agg.InputLimit == 0 {
				agg.InputLimit = m.Limit.Input
			}
			if agg.OutputLimit == 0 {
				agg.OutputLimit = m.Limit.Output
			}
			if agg.GoLimitsRaw == "" {
				agg.GoLimitsRaw = rawJSONString(m.Go)
			}
		}
	}

	// Canonical priority order: Go -> Zen -> Ollama.
	addOpenCode(config.UpstreamGo, goModels)
	addOpenCode(config.UpstreamZen, zenModels)

	for _, om := range ollamaModels {
		id := strings.TrimSpace(om.Name)
		if id == "" {
			continue
		}
		tgt := config.UpstreamTarget{
			RealModel:      id,
			Protocol:       config.ProtocolChat,
			RecommendedAPI: "chat-completions",
			Group:          "ollama",
			BaseURL:        strings.TrimRight(config.BaseURLFor(config.UpstreamOllama), "/"),
		}
		agg, exists := out[id]
		if !exists {
			out[id] = &aggregatedModel{
				ID:        id,
				Name:      id,
				ModelType: "chat",
				Tags:      []string{"text"},
				Channels:  []config.Upstream{config.UpstreamOllama},
				Targets:   map[config.Upstream]config.UpstreamTarget{config.UpstreamOllama: tgt},
			}
			continue
		}
		if agg.ModelType != "" && agg.ModelType != "chat" {
			warnings = append(warnings, fmt.Sprintf("skipped merging ollama into non-chat model %q (type=%s)", id, agg.ModelType))
			continue
		}
		if !containsUpstream(agg.Channels, config.UpstreamOllama) {
			agg.Channels = append(agg.Channels, config.UpstreamOllama)
			res.MatchedCount++
		}
		agg.Targets[config.UpstreamOllama] = tgt
	}

	return out, skipped, warnings
}

func buildOpenCodeTarget(ch config.Upstream, m openCodeCatalogModel) (config.UpstreamTarget, bool) {
	endpoints := make(map[string]config.TargetEndpoint, len(m.API))
	for apiKey, spec := range m.API {
		proto, ok := config.ProtocolFromOpenCodeAPI(apiKey)
		if !ok {
			continue
		}
		endpoints[apiKey] = config.TargetEndpoint{
			Protocol:      proto,
			BaseURL:       strings.TrimRight(strings.TrimSpace(spec.BaseURL), "/"),
			Compatibility: spec.Compatibility,
			Capabilities:  spec.Capabilities,
		}
	}

	var primaryProto config.Protocol
	var primaryBase string
	var reasoningField string

	if p, ok := config.ProtocolFromOpenCodeAPI(m.RecommendedAPI); ok {
		primaryProto = p
	}
	if ep, ok := endpoints[m.RecommendedAPI]; ok {
		primaryBase = ep.BaseURL
		if ep.Compatibility != nil && ep.Compatibility.ReasoningField != "" {
			reasoningField = ep.Compatibility.ReasoningField
		}
	}

	// Fallback if catalog entry (e.g. minimal mock JSON in tests) omitted explicit api map.
	if primaryProto == "" {
		if len(endpoints) > 0 {
			for _, candidate := range []string{"chat-completions", "messages", "responses", "embeddings", "systemone", "generate-content", "interactions"} {
				if ep, ok := endpoints[candidate]; ok {
					primaryProto = ep.Protocol
					primaryBase = ep.BaseURL
					break
				}
			}
		}
	}
	if primaryProto == "" {
		switch normalizeModelType(m.Type) {
		case "embedding":
			primaryProto = config.ProtocolEmbeddings
		case "decision":
			primaryProto = config.ProtocolSystemOne
		default:
			primaryProto = config.ProtocolChat
		}
	}
	if reasoningField == "" {
		for _, ep := range endpoints {
			if ep.Compatibility != nil && ep.Compatibility.ReasoningField != "" {
				reasoningField = ep.Compatibility.ReasoningField
				break
			}
		}
	}

	return config.UpstreamTarget{
		RealModel:      strings.TrimSpace(m.ID),
		Protocol:       primaryProto,
		RecommendedAPI: strings.TrimSpace(m.RecommendedAPI),
		Group:          string(ch),
		BaseURL:        primaryBase,
		ReasoningField: reasoningField,
		Endpoints:      endpoints,
	}, true
}

func retainFailedSourceChannels(agg *aggregatedModel, existingRow store.ModelRouteRow, existed, goOK, zenOK, ollamaOK bool) *aggregatedModel {
	if !existed {
		return agg
	}
	existingRoute := store.ModelRouteFromRow(existingRow)
	cp := *agg
	cp.Channels = append([]config.Upstream(nil), agg.Channels...)
	cp.Targets = make(map[config.Upstream]config.UpstreamTarget, len(agg.Targets))
	for k, v := range agg.Targets {
		cp.Targets[k] = v
	}
	for _, u := range existingRoute.Upstreams {
		if containsUpstream(cp.Channels, u) {
			continue
		}
		if upstreamFetchFailed(u, goOK, zenOK, ollamaOK) {
			cp.Channels = append(cp.Channels, u)
			if tgt, ok := existingRoute.Targets[u]; ok {
				cp.Targets[u] = tgt
			}
		}
	}
	return &cp
}

func buildRouteFromAggregated(agg *aggregatedModel, existingRow store.ModelRouteRow, existed, syncMetadata bool, syncedAt *time.Time) config.ModelRoute {
	var route config.ModelRoute
	if existed {
		route = store.ModelRouteFromRow(existingRow)
	} else {
		route = config.ModelRoute{
			ID:     agg.ID,
			Status: config.ModelStatusPtr(config.ModelStatusEnabled),
		}
	}

	if !config.IsModelFieldCustomized(route, "name") {
		route.Name = agg.Name
	}
	route.CanonicalID = agg.CanonicalID
	route.ModelType = agg.ModelType
	route.Description = agg.Description
	route.KnowledgeCutoff = agg.KnowledgeCutoff
	if !config.IsModelFieldCustomized(route, "context_len") {
		route.ContextLen = agg.ContextLen
	}
	route.InputLimit = agg.InputLimit
	route.OutputLimit = agg.OutputLimit
	route.CapabilitiesJSON = agg.CapabilitiesRaw
	route.CostJSON = agg.CostRaw
	route.ModalitiesJSON = agg.ModalitiesRaw
	route.GoLimitsJSON = agg.GoLimitsRaw
	if agg.RawMetadata != "" {
		route.RawMetadataJSON = agg.RawMetadata
	}
	if !config.IsModelFieldCustomized(route, "tags") {
		route.Tags = config.NormalizeModelTags(agg.Tags)
	}

	// Merge targets while respecting admin overrides on specific channel target fields.
	mergedTargets := make(map[config.Upstream]config.UpstreamTarget, len(agg.Targets))
	for ch, tgt := range agg.Targets {
		if existed && route.Targets != nil {
			if prev, ok := route.Targets[ch]; ok {
				if config.IsModelFieldCustomized(route, "targets") {
					if prev.RealModel != "" {
						tgt.RealModel = prev.RealModel
					}
					if prev.Protocol != "" {
						tgt.Protocol = prev.Protocol
					}
					if prev.Group != "" {
						tgt.Group = prev.Group
					}
				}
			}
		}
		if g, ok := route.UpstreamGroups[ch]; ok && g != "" && config.IsModelFieldCustomized(route, "upstream_groups") {
			tgt.Group = g
		}
		mergedTargets[ch] = tgt
	}
	if existed && config.IsModelFieldCustomized(route, "targets") {
		for ch, prev := range route.Targets {
			if _, ok := mergedTargets[ch]; !ok {
				mergedTargets[ch] = prev
			}
		}
	}
	route.Targets = mergedTargets

	if !existed || !config.IsModelFieldCustomized(route, "upstreams") {
		route.Upstreams = orderChannelsByPriority(agg.Channels)
	}
	if !existed || !config.IsModelFieldCustomized(route, "upstream") {
		if len(route.Upstreams) > 0 {
			route.Upstream = route.Upstreams[0]
		}
	}
	if primaryTgt, ok := route.Targets[route.Upstream]; ok {
		if !existed || !config.IsModelFieldCustomized(route, "protocol") {
			route.Protocol = primaryTgt.Protocol
		}
		if !existed || !config.IsModelFieldCustomized(route, "real_model") {
			route.RealModel = primaryTgt.RealModel
		}
		if !existed || !config.IsModelFieldCustomized(route, "group") {
			route.Group = route.ResolveUpstreamGroup(route.Upstream)
		}
	}
	return route
}

func orderChannelsByPriority(in []config.Upstream) []config.Upstream {
	order := map[config.Upstream]int{
		config.UpstreamGo:     0,
		config.UpstreamZen:    1,
		config.UpstreamOllama: 2,
	}
	seen := map[config.Upstream]bool{}
	var out []config.Upstream
	for _, ch := range in {
		if !seen[ch] {
			seen[ch] = true
			out = append(out, ch)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		oi, okI := order[out[i]]
		oj, okJ := order[out[j]]
		if !okI {
			oi = 99
		}
		if !okJ {
			oj = 99
		}
		return oi < oj
	})
	return out
}

func normalizeModelType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "" {
		return "chat"
	}
	return t
}

func isSupportedModelType(mType string) bool {
	return mType == "chat" || mType == "embedding" || mType == "decision"
}

func deriveOpenCodeTags(mType string, m openCodeCatalogModel) []string {
	var tags []string
	if mType == "embedding" {
		tags = append(tags, "embedding")
	} else if mType == "decision" {
		tags = append(tags, "decision")
	}

	var mod openCodeModalities
	if len(m.Modalities) > 0 {
		_ = json.Unmarshal(m.Modalities, &mod)
	}
	for _, inMod := range mod.Input {
		l := strings.ToLower(inMod)
		switch {
		case l == "text":
			tags = append(tags, "text")
		case strings.HasPrefix(l, "image/"), l == "image":
			tags = append(tags, "vision")
		case strings.HasPrefix(l, "audio/"), l == "audio":
			tags = append(tags, "audio")
		case strings.HasPrefix(l, "video/"), l == "video":
			tags = append(tags, "video")
		case l == "application/pdf":
			tags = append(tags, "pdf")
		}
	}
	if len(tags) == 0 {
		tags = append(tags, "text")
	}

	var caps openCodeCapabilities
	if len(m.Capabilities) > 0 {
		_ = json.Unmarshal(m.Capabilities, &caps)
		if caps.Tools.Supported {
			tags = append(tags, "tools")
		}
		if caps.Reasoning.Supported {
			tags = append(tags, "reasoning")
		}
		if caps.StructuredOutput {
			tags = append(tags, "structured")
		}
	}
	return config.NormalizeModelTags(tags)
}

func modelRouteContentChanged(old, new store.ModelRouteRow) bool {
	return old.ID != new.ID ||
		old.Name != new.Name ||
		old.CanonicalID != new.CanonicalID ||
		old.ModelType != new.ModelType ||
		old.PrimaryChannel != new.PrimaryChannel ||
		old.ChannelsJSON != new.ChannelsJSON ||
		old.TargetsJSON != new.TargetsJSON ||
		old.CapabilitiesJSON != new.CapabilitiesJSON ||
		old.CostJSON != new.CostJSON ||
		old.ModalitiesJSON != new.ModalitiesJSON ||
		old.GoLimitsJSON != new.GoLimitsJSON ||
		old.ContextLen != new.ContextLen ||
		old.InputLimit != new.InputLimit ||
		old.OutputLimit != new.OutputLimit ||
		old.Status != new.Status ||
		old.Priority != new.Priority ||
		old.TagsJSON != new.TagsJSON ||
		old.Description != new.Description ||
		old.KnowledgeCutoff != new.KnowledgeCutoff ||
		old.IsCustomized != new.IsCustomized ||
		old.CustomizedFieldsJSON != new.CustomizedFieldsJSON
}

func upstreamFetchFailed(u config.Upstream, goOK, zenOK, ollamaOK bool) bool {
	switch u {
	case config.UpstreamGo:
		return !goOK
	case config.UpstreamZen:
		return !zenOK
	case config.UpstreamOllama:
		return !ollamaOK
	default:
		return true
	}
}

func containsUpstream(slice []config.Upstream, target config.Upstream) bool {
	for _, u := range slice {
		if u == target {
			return true
		}
	}
	return false
}

func sortedMapKeys(m map[string]*aggregatedModel) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func rawJSONString(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	return s
}

func nonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
