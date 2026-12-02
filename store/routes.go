package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

// ModelRouteRow persists a model route and its OpenCode metadata in SQLite.
type ModelRouteRow struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	CanonicalID          string     `json:"canonical_id,omitempty"`
	ModelType            string     `json:"model_type"`
	PrimaryChannel       string     `json:"primary_channel"`
	ChannelsJSON         string     `json:"channels_json,omitempty"`
	TargetsJSON          string     `json:"targets_json,omitempty"`
	CapabilitiesJSON     string     `json:"capabilities_json,omitempty"`
	CostJSON             string     `json:"cost_json,omitempty"`
	ModalitiesJSON       string     `json:"modalities_json,omitempty"`
	GoLimitsJSON         string     `json:"go_limits_json,omitempty"`
	RawMetadataJSON      string     `json:"raw_metadata_json,omitempty"`
	TagsJSON             string     `json:"tags_json,omitempty"`
	Description          string     `json:"description,omitempty"`
	KnowledgeCutoff      string     `json:"knowledge_cutoff,omitempty"`
	ContextLen           int        `json:"context_len"`
	InputLimit           int        `json:"input_limit"`
	OutputLimit          int        `json:"output_limit"`
	Status               int        `json:"status"`
	Priority             int        `json:"priority"`
	IsCustomized         bool       `json:"is_customized"`
	CustomizedFieldsJSON string     `json:"customized_fields_json,omitempty"`
	LastSyncedAt         *time.Time `json:"last_synced_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`

	// Legacy compatibility projection fields (populated from TargetsJSON/ChannelsJSON on conversion):
	Upstream           string `json:"upstream,omitempty"`
	UpstreamsJSON      string `json:"upstreams_json,omitempty"`
	UpstreamGroupsJSON string `json:"upstream_groups_json,omitempty"`
	Protocol           string `json:"protocol,omitempty"`
	RealModel          string `json:"real_model,omitempty"`
	Group              string `json:"group,omitempty"`
	PricingJSON        string `json:"pricing_json,omitempty"`
}

// ModelMappingRow persists an operator-managed model alias rule.
type ModelMappingRow struct {
	SourceModel string    `json:"source_model"`
	TargetModel string    `json:"target_model"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SyncStateRow tracks last synchronization status per upstream catalog source.
type SyncStateRow struct {
	Source     string     `json:"source"`
	LastSyncAt *time.Time `json:"last_sync_at,omitempty"`
	LastStatus string     `json:"last_status"`
	LastError  string     `json:"last_error,omitempty"`
	ModelCount int        `json:"model_count"`
	ETag       string     `json:"etag,omitempty"`
}

// LoadModelRoutes returns all model routes ordered by priority desc, id asc.
func LoadModelRoutes() ([]ModelRouteRow, error) {
	rows, err := getReadDB().Query(`
		SELECT id, name, canonical_id, model_type, primary_channel, channels_json,
		       targets_json, capabilities_json, cost_json, modalities_json, go_limits_json,
		       raw_metadata_json, tags_json, description, knowledge_cutoff,
		       context_len, input_limit, output_limit, status, priority,
		       is_customized, customized_fields_json, last_synced_at, created_at, updated_at
		FROM model_routes ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ModelRouteRow
	for rows.Next() {
		r, scanErr := scanModelRouteRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetModelRouteByID fetches a single persisted route by id.
func GetModelRouteByID(id string) (*ModelRouteRow, error) {
	row := getReadDB().QueryRow(`
		SELECT id, name, canonical_id, model_type, primary_channel, channels_json,
		       targets_json, capabilities_json, cost_json, modalities_json, go_limits_json,
		       raw_metadata_json, tags_json, description, knowledge_cutoff,
		       context_len, input_limit, output_limit, status, priority,
		       is_customized, customized_fields_json, last_synced_at, created_at, updated_at
		FROM model_routes WHERE id = ?`, strings.TrimSpace(id))
	r, err := scanModelRouteRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &r, nil
}

// SaveModelRoute inserts or updates a single model route atomically.
func SaveModelRoute(r *ModelRouteRow) error {
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	_, err := getWriteDB().Exec(`
		INSERT INTO model_routes (
			id, name, canonical_id, model_type, primary_channel, channels_json,
			targets_json, capabilities_json, cost_json, modalities_json, go_limits_json,
			raw_metadata_json, tags_json, description, knowledge_cutoff,
			context_len, input_limit, output_limit, status, priority,
			is_customized, customized_fields_json, last_synced_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			canonical_id = excluded.canonical_id,
			model_type = excluded.model_type,
			primary_channel = excluded.primary_channel,
			channels_json = excluded.channels_json,
			targets_json = excluded.targets_json,
			capabilities_json = excluded.capabilities_json,
			cost_json = excluded.cost_json,
			modalities_json = excluded.modalities_json,
			go_limits_json = excluded.go_limits_json,
			raw_metadata_json = excluded.raw_metadata_json,
			tags_json = excluded.tags_json,
			description = excluded.description,
			knowledge_cutoff = excluded.knowledge_cutoff,
			context_len = excluded.context_len,
			input_limit = excluded.input_limit,
			output_limit = excluded.output_limit,
			status = excluded.status,
			priority = excluded.priority,
			is_customized = excluded.is_customized,
			customized_fields_json = excluded.customized_fields_json,
			last_synced_at = excluded.last_synced_at,
			updated_at = excluded.updated_at`,
		r.ID, r.Name, r.CanonicalID, r.ModelType, r.PrimaryChannel, nonEmptyJSON(r.ChannelsJSON, "[]"),
		nonEmptyJSON(r.TargetsJSON, "{}"), nonEmptyJSON(r.CapabilitiesJSON, "{}"), nonEmptyJSON(r.CostJSON, "{}"),
		nonEmptyJSON(r.ModalitiesJSON, "{}"), nonEmptyJSON(r.GoLimitsJSON, "{}"),
		r.RawMetadataJSON, nonEmptyJSON(r.TagsJSON, "[]"), r.Description, r.KnowledgeCutoff,
		r.ContextLen, r.InputLimit, r.OutputLimit, r.Status, r.Priority,
		boolToInt(r.IsCustomized), nonEmptyJSON(r.CustomizedFieldsJSON, "[]"),
		nullableTime(r.LastSyncedAt), r.CreatedAt, r.UpdatedAt,
	)
	if err != nil {
		return err
	}
	return ReloadSnapshot()
}

// ReplaceModelRoutes replaces the complete model catalog in one SQLite transaction.
func ReplaceModelRoutes(rows []ModelRouteRow) error {
	tx, err := getWriteDB().Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM model_routes`); err != nil {
		return err
	}
	now := time.Now().UTC()
	stmt, err := tx.Prepare(`
		INSERT INTO model_routes (
			id, name, canonical_id, model_type, primary_channel, channels_json,
			targets_json, capabilities_json, cost_json, modalities_json, go_limits_json,
			raw_metadata_json, tags_json, description, knowledge_cutoff,
			context_len, input_limit, output_limit, status, priority,
			is_customized, customized_fields_json, last_synced_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, r := range rows {
		created := r.CreatedAt
		if created.IsZero() {
			created = now
		}
		if _, err := stmt.Exec(
			r.ID, r.Name, r.CanonicalID, r.ModelType, r.PrimaryChannel, nonEmptyJSON(r.ChannelsJSON, "[]"),
			nonEmptyJSON(r.TargetsJSON, "{}"), nonEmptyJSON(r.CapabilitiesJSON, "{}"), nonEmptyJSON(r.CostJSON, "{}"),
			nonEmptyJSON(r.ModalitiesJSON, "{}"), nonEmptyJSON(r.GoLimitsJSON, "{}"),
			r.RawMetadataJSON, nonEmptyJSON(r.TagsJSON, "[]"), r.Description, r.KnowledgeCutoff,
			r.ContextLen, r.InputLimit, r.OutputLimit, r.Status, r.Priority,
			boolToInt(r.IsCustomized), nonEmptyJSON(r.CustomizedFieldsJSON, "[]"),
			nullableTime(r.LastSyncedAt), created, now,
		); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return ReloadSnapshot()
}

// DeleteModelRoute removes a route by id and refreshes the snapshot.
func DeleteModelRoute(id string) error {
	_, err := getWriteDB().Exec(`DELETE FROM model_routes WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	return ReloadSnapshot()
}

// LoadModelMappings returns all operator model aliases sorted by source_model.
func LoadModelMappings() ([]ModelMappingRow, error) {
	rows, err := getReadDB().Query(`SELECT source_model, target_model, created_at, updated_at FROM model_mappings ORDER BY source_model ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ModelMappingRow
	for rows.Next() {
		var r ModelMappingRow
		if err := rows.Scan(&r.SourceModel, &r.TargetModel, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveModelMapping inserts or updates an alias rule and reloads the snapshot.
func SaveModelMapping(r *ModelMappingRow) error {
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	_, err := getWriteDB().Exec(`
		INSERT INTO model_mappings (source_model, target_model, created_at, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(source_model) DO UPDATE SET
			target_model = excluded.target_model,
			updated_at = excluded.updated_at`,
		strings.TrimSpace(r.SourceModel), strings.TrimSpace(r.TargetModel), r.CreatedAt, r.UpdatedAt,
	)
	if err != nil {
		return err
	}
	return ReloadSnapshot()
}

// DeleteModelMapping removes an alias rule by source_model.
func DeleteModelMapping(sourceModel string) error {
	_, err := getWriteDB().Exec(`DELETE FROM model_mappings WHERE source_model = ?`, strings.TrimSpace(sourceModel))
	if err != nil {
		return err
	}
	return ReloadSnapshot()
}

// SaveSyncState records the latest catalog sync outcome per source.
func SaveSyncState(st SyncStateRow) error {
	_, err := getWriteDB().Exec(`
		INSERT INTO sync_state (source, last_sync_at, last_status, last_error, model_count, etag)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(source) DO UPDATE SET
			last_sync_at = excluded.last_sync_at,
			last_status = excluded.last_status,
			last_error = excluded.last_error,
			model_count = excluded.model_count,
			etag = excluded.etag`,
		st.Source, nullableTime(st.LastSyncAt), st.LastStatus, st.LastError, st.ModelCount, st.ETag,
	)
	return err
}

// LoadSyncStates returns all sync source status rows.
func LoadSyncStates() ([]SyncStateRow, error) {
	rows, err := getReadDB().Query(`SELECT source, last_sync_at, last_status, last_error, model_count, etag FROM sync_state ORDER BY source ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncStateRow
	for rows.Next() {
		var r SyncStateRow
		var synced sql.NullTime
		if err := rows.Scan(&r.Source, &synced, &r.LastStatus, &r.LastError, &r.ModelCount, &r.ETag); err != nil {
			return nil, err
		}
		r.LastSyncAt = nullTimePtr(synced)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ModelRouteFromRow converts a v2 ModelRouteRow into runtime config.ModelRoute.
func ModelRouteFromRow(r ModelRouteRow) config.ModelRoute {
	status := r.Status
	if status != config.ModelStatusDisabled {
		status = config.ModelStatusEnabled
	}
	upstreams := decodeUpstreamSlice(r.ChannelsJSON)
	if len(upstreams) == 0 && r.UpstreamsJSON != "" {
		upstreams = decodeUpstreamSlice(r.UpstreamsJSON)
	}
	filteredUpstreams := upstreams[:0]
	for _, u := range upstreams {
		if config.IsValidUpstream(u) {
			filteredUpstreams = append(filteredUpstreams, u)
		}
	}
	upstreams = filteredUpstreams

	primary := config.Upstream(strings.TrimSpace(r.PrimaryChannel))
	if primary == "" {
		primary = config.Upstream(strings.TrimSpace(r.Upstream))
	}
	if !config.IsValidUpstream(primary) {
		primary = ""
	}
	if len(upstreams) > 0 {
		foundPrimary := false
		for _, u := range upstreams {
			if u == primary {
				foundPrimary = true
				break
			}
		}
		if !foundPrimary {
			primary = upstreams[0]
		}
	}
	if primary == "" {
		primary = config.UpstreamGo
	}

	allowedTargets := map[config.Upstream]bool{primary: true}
	if len(upstreams) > 0 {
		allowedTargets = make(map[config.Upstream]bool, len(upstreams))
		for _, u := range upstreams {
			allowedTargets[u] = true
		}
	}

	var targets map[config.Upstream]config.UpstreamTarget
	if raw := strings.TrimSpace(r.TargetsJSON); raw != "" && raw != "{}" {
		_ = json.Unmarshal([]byte(raw), &targets)
	}
	for ch := range targets {
		if !config.IsValidUpstream(ch) || !allowedTargets[ch] {
			delete(targets, ch)
		}
	}

	proto := config.Protocol(strings.TrimSpace(r.Protocol))
	realModel := strings.TrimSpace(r.RealModel)
	group := strings.TrimSpace(r.Group)
	var upstreamGroups map[config.Upstream]string
	for ch, tgt := range targets {
		if tgt.Group != "" {
			if upstreamGroups == nil {
				upstreamGroups = map[config.Upstream]string{}
			}
			upstreamGroups[ch] = tgt.Group
		}
		if ch == primary {
			if proto == "" {
				proto = tgt.Protocol
			}
			if realModel == "" {
				realModel = tgt.RealModel
			}
			if group == "" {
				group = tgt.Group
			}
		}
	}
	if proto == "" {
		proto = config.ProtocolChat
	}
	if realModel == "" {
		realModel = strings.TrimSpace(r.ID)
	}
	if group == "" {
		group = string(primary)
	}

	mType := strings.TrimSpace(r.ModelType)
	if mType == "" {
		mType = "chat"
	}

	route := config.ModelRoute{
		ID:               strings.TrimSpace(r.ID),
		Name:             strings.TrimSpace(r.Name),
		CanonicalID:      strings.TrimSpace(r.CanonicalID),
		ModelType:        mType,
		Upstream:         primary,
		Upstreams:        upstreams,
		UpstreamGroups:   upstreamGroups,
		Targets:          targets,
		Protocol:         proto,
		RealModel:        realModel,
		Group:            group,
		ContextLen:       r.ContextLen,
		InputLimit:       r.InputLimit,
		OutputLimit:      r.OutputLimit,
		Status:           config.ModelStatusPtr(status),
		Priority:         r.Priority,
		Tags:             config.NormalizeModelTags(decodeStringSlice(r.TagsJSON)),
		CapabilitiesJSON: r.CapabilitiesJSON,
		CostJSON:         r.CostJSON,
		ModalitiesJSON:   r.ModalitiesJSON,
		GoLimitsJSON:     r.GoLimitsJSON,
		RawMetadataJSON:  r.RawMetadataJSON,
		Description:      r.Description,
		KnowledgeCutoff:  r.KnowledgeCutoff,
		IsCustomized:     r.IsCustomized,
		CustomizedFields: config.NormalizeCustomizedFields(decodeStringSlice(r.CustomizedFieldsJSON)),
	}
	if route.Name == "" {
		route.Name = route.ID
	}
	route.IsCustomized = route.IsCustomized || len(route.CustomizedFields) > 0
	return route
}

// NewModelRouteRow serializes a runtime config.ModelRoute into a v2 ModelRouteRow.
func NewModelRouteRow(m config.ModelRoute) ModelRouteRow {
	status := config.ModelStatusEnabled
	if m.Status != nil && *m.Status == config.ModelStatusDisabled {
		status = config.ModelStatusDisabled
	}
	if m.Upstream == "" {
		m.Upstream = config.UpstreamGo
	}
	if m.Protocol == "" {
		m.Protocol = config.ProtocolChat
	}
	if strings.TrimSpace(m.RealModel) == "" {
		m.RealModel = m.ID
	}
	if strings.TrimSpace(m.Name) == "" {
		m.Name = m.ID
	}
	if strings.TrimSpace(m.ModelType) == "" {
		m.ModelType = "chat"
	}
	channels := m.Upstreams
	if channels == nil {
		channels = []config.Upstream{m.Upstream}
	}
	targets := m.Targets
	if len(targets) == 0 {
		targets = map[config.Upstream]config.UpstreamTarget{}
	}
	for _, ch := range channels {
		tgt := targets[ch]
		if tgt.RealModel == "" {
			tgt.RealModel = m.RealModel
		}
		if tgt.Protocol == "" {
			tgt.Protocol = m.Protocol
		}
		if tgt.Group == "" {
			if g, ok := m.UpstreamGroups[ch]; ok && g != "" {
				tgt.Group = g
			} else if ch == m.Upstream && m.Group != "" {
				tgt.Group = m.Group
			} else {
				tgt.Group = string(ch)
			}
		}
		targets[ch] = tgt
	}

	now := time.Now().UTC()
	return ModelRouteRow{
		ID:                   strings.TrimSpace(m.ID),
		Name:                 strings.TrimSpace(m.Name),
		CanonicalID:          strings.TrimSpace(m.CanonicalID),
		ModelType:            strings.TrimSpace(m.ModelType),
		PrimaryChannel:       string(m.Upstream),
		ChannelsJSON:         encodeUpstreamSlice(channels),
		TargetsJSON:          encodeJSONDefault(targets, "{}"),
		CapabilitiesJSON:     nonEmptyJSON(m.CapabilitiesJSON, "{}"),
		CostJSON:             nonEmptyJSON(m.CostJSON, "{}"),
		ModalitiesJSON:       nonEmptyJSON(m.ModalitiesJSON, "{}"),
		GoLimitsJSON:         nonEmptyJSON(m.GoLimitsJSON, "{}"),
		RawMetadataJSON:      m.RawMetadataJSON,
		TagsJSON:             encodeJSONDefault(config.NormalizeModelTags(m.Tags), "[]"),
		Description:          m.Description,
		KnowledgeCutoff:      m.KnowledgeCutoff,
		ContextLen:           m.ContextLen,
		InputLimit:           m.InputLimit,
		OutputLimit:          m.OutputLimit,
		Status:               status,
		Priority:             m.Priority,
		IsCustomized:         m.IsCustomized || len(m.CustomizedFields) > 0,
		CustomizedFieldsJSON: encodeJSONDefault(config.NormalizeCustomizedFields(m.CustomizedFields), "[]"),
		LastSyncedAt:         &now,
		Upstream:             string(m.Upstream),
		UpstreamsJSON:        encodeUpstreamSlice(channels),
		UpstreamGroupsJSON:   encodeJSONDefault(m.UpstreamGroups, "{}"),
		Protocol:             string(m.Protocol),
		RealModel:            strings.TrimSpace(m.RealModel),
		Group:                m.ResolveUpstreamGroup(m.Upstream),
	}
}

func scanModelRouteRow(s rowScanner) (ModelRouteRow, error) {
	var (
		r          ModelRouteRow
		customInt  int
		lastSynced sql.NullTime
	)
	err := s.Scan(
		&r.ID, &r.Name, &r.CanonicalID, &r.ModelType, &r.PrimaryChannel, &r.ChannelsJSON,
		&r.TargetsJSON, &r.CapabilitiesJSON, &r.CostJSON, &r.ModalitiesJSON, &r.GoLimitsJSON,
		&r.RawMetadataJSON, &r.TagsJSON, &r.Description, &r.KnowledgeCutoff,
		&r.ContextLen, &r.InputLimit, &r.OutputLimit, &r.Status, &r.Priority,
		&customInt, &r.CustomizedFieldsJSON, &lastSynced, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return ModelRouteRow{}, err
	}
	r.IsCustomized = customInt != 0
	r.LastSyncedAt = nullTimePtr(lastSynced)
	r.Upstream = r.PrimaryChannel
	r.UpstreamsJSON = r.ChannelsJSON
	return r, nil
}

func nonEmptyJSON(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback
	}
	return s
}

func encodeJSONDefault(v any, fallback string) string {
	if v == nil {
		return fallback
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return fallback
	}
	return string(b)
}

func decodeStringSlice(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func decodeUpstreamSlice(raw string) []config.Upstream {
	names := decodeStringSlice(raw)
	if len(names) == 0 {
		return nil
	}
	out := make([]config.Upstream, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n != "" {
			out = append(out, config.Upstream(n))
		}
	}
	return out
}

func encodeUpstreamSlice(upstreams []config.Upstream) string {
	if len(upstreams) == 0 {
		return "[]"
	}
	names := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		if strings.TrimSpace(string(u)) != "" {
			names = append(names, string(u))
		}
	}
	return encodeJSONDefault(names, "[]")
}
