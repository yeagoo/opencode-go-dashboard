package api

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/config"
)

// listModels handles GET /v1/models, returning enabled catalog entries cleanly.
func listModels(c *gin.Context) {
	all := config.AllEnabledModels()
	out := make([]gin.H, 0, len(all))
	for _, m := range all {
		item := gin.H{
			"id":               m.ID,
			"object":           "model",
			"created":          0,
			"owned_by":         "opencode-go",
			"name":             m.Name,
			"canonical_id":     m.CanonicalID,
			"type":             m.ModelType,
			"protocol":         string(m.Protocol),
			"channels":         m.Upstreams,
			"context_length":   m.ContextLen,
			"context_len":      m.ContextLen,
			"output_limit":     m.OutputLimit,
			"priority":         m.Priority,
			"tags":             m.Tags,
			"description":      m.Description,
			"knowledge_cutoff": m.KnowledgeCutoff,
		}
		if m.CapabilitiesJSON != "" && m.CapabilitiesJSON != "{}" {
			item["capabilities"] = json.RawMessage(m.CapabilitiesJSON)
		}
		if m.ModalitiesJSON != "" && m.ModalitiesJSON != "{}" {
			item["modalities"] = json.RawMessage(m.ModalitiesJSON)
		}
		out = append(out, item)
	}
	c.JSON(http.StatusOK, gin.H{
		"object": "list",
		"data":   out,
	})
}
