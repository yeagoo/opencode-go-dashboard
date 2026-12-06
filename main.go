package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/yeagoo/opencode-go-dashboard/admin"
	"github.com/yeagoo/opencode-go-dashboard/api"
	"github.com/yeagoo/opencode-go-dashboard/config"
	"github.com/yeagoo/opencode-go-dashboard/internal/lock"
	"github.com/yeagoo/opencode-go-dashboard/internal/security"
	"github.com/yeagoo/opencode-go-dashboard/modelsync"
	"github.com/yeagoo/opencode-go-dashboard/pool"
	"github.com/yeagoo/opencode-go-dashboard/store"
	"github.com/yeagoo/opencode-go-dashboard/upstream"
	"github.com/yeagoo/opencode-go-dashboard/web"
)

func main() {
	cfg := config.Load()

	// Refuse startup if admin password or JWT secret is insecure.
	if err := config.ValidateSecurity(); err != nil {
		log.Fatalf("SECURITY CHECK FAILED: %v\nSet ADMIN_PASSWORD (>=8 chars, non-default) and JWT_SECRET (>=32 chars).", err)
	}

	// Initialize AES-GCM master key & HMAC token pepper before opening DB.
	secRes, err := security.Init(cfg.DataEncryptionKey, cfg.TokenPepper, cfg.JWTSecret)
	if err != nil {
		log.Fatalf("SECURITY INIT FAILED: %v", err)
	}
	if secRes.DerivedEncKeyFromJWT || secRes.DerivedPepperFromJWT {
		log.Printf("warn: DATA_ENCRYPTION_KEY and/or TOKEN_PEPPER not explicitly configured; derived domain-separated keys from JWT_SECRET")
	}

	// Acquire exclusive single-instance process lock on storage directory.
	var instanceLock *lock.FileLock
	if !strings.Contains(cfg.DBPath, ":memory:") && !strings.Contains(cfg.DBPath, "mode=memory") {
		lockPath := filepath.Join(filepath.Dir(cfg.DBPath), ".gateway.lock")
		instanceLock, err = lock.Acquire(lockPath)
		if err != nil {
			log.Fatalf("INSTANCE LOCK FAILED: %v", err)
		}
		defer func() {
			if rErr := instanceLock.Release(); rErr != nil {
				log.Printf("warn: release gateway lock failed: %v", rErr)
			}
		}()
	}

	// Open WAL SQLite database, run v2 migrations, and hydrate snapshot/runtime.
	if err := store.Init(); err != nil {
		log.Fatalf("store init failed: %v", err)
	}
	ensureBootstrapToken()

	loadModelRoutes()
	loadModelMappings()
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 30*time.Second)
	if result, err := modelsync.Sync(syncCtx, modelsync.Options{}); err != nil {
		log.Printf("warn: model catalog sync failed: %v", err)
	} else {
		log.Printf("synced model catalog: opencode=%d ollama=%d matched=%d created=%d updated=%d warnings=%v",
			result.OpenCodeCount, result.OllamaCount, result.MatchedCount, result.CreatedCount, result.UpdatedCount, result.Warnings)
	}
	syncCancel()

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	modelsync.StartBackground(bgCtx, 6*time.Hour, modelsync.Options{}, func(result modelsync.Result, err error) {
		if err != nil {
			log.Printf("warn: background model catalog sync failed: %v", err)
			return
		}
		log.Printf("background model catalog synced: opencode=%d ollama=%d matched=%d created=%d updated=%d warnings=%v",
			result.OpenCodeCount, result.OllamaCount, result.MatchedCount, result.CreatedCount, result.UpdatedCount, result.Warnings)
	})

	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	picker := pool.NewPicker()
	admin.StartQuotaSyncBackground(bgCtx, picker)
	root := api.NewRouter(picker)
	cfGuard, err := admin.NewCFAccessMiddleware()
	if err != nil {
		log.Fatalf("cloudflare access init failed: %v", err)
	}
	admin.MountAdminApp(root, picker, web.AdminHandler(), cfGuard)

	addr := ":" + cfg.Port
	log.Printf("opencode-go-dashboard listening on %s", addr)
	log.Printf("  go base url        : %s", cfg.GoBaseURL)
	log.Printf("  ollama base url    : %s", cfg.OllamaBaseURL)
	if cfg.CFAccessEnabled() {
		team, _ := cfg.NormalizedCFAccessTeamDomain()
		log.Printf("  cf access guard    : enabled (%s, %d aud)", team, len(cfg.CFAccessAudiences()))
	} else {
		log.Printf("  cf access guard    : disabled")
	}
	if cfg.AutoPrefixSessionAffinity {
		log.Printf("  prefix affinity    : enabled (inject_upstream_header=%v)", cfg.InjectPrefixOpenCodeSession)
	} else {
		log.Printf("  prefix affinity    : disabled")
	}
	log.Printf("  models             : %d registered", len(config.AllModels()))
	log.Printf("  mappings           : %d configured", len(config.AllModelMappings()))

	srv := &http.Server{
		Addr:              addr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Printf("shutting down server...")

	// Shutdown sequence: stop HTTP -> drain in-flight requests -> flush usage logs -> close SQLite -> close HTTP pool -> release lock.
	bgCancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server forced shutdown: %v", err)
	}
	if err := store.Close(); err != nil {
		log.Printf("warn: store close error: %v", err)
	}
	upstream.CloseIdleConnections()
	log.Printf("server exited cleanly")
}

func loadModelMappings() {
	rows, err := store.LoadModelMappings()
	if err != nil {
		log.Printf("warn: cannot load model mappings: %v", err)
		config.LoadModelMappings()
		return
	}
	mappings := make(map[string]string, len(rows))
	for _, r := range rows {
		mappings[r.SourceModel] = r.TargetModel
	}
	if len(mappings) > 0 {
		config.RegisterModelMappings(mappings)
	}
	config.LoadModelMappings()
}

func loadModelRoutes() {
	rows, err := store.LoadModelRoutes()
	if err != nil {
		log.Printf("warn: cannot load model routes: %v", err)
		return
	}
	if len(rows) == 0 {
		log.Printf("model routes DB is empty; waiting for first sync to populate from upstream APIs")
		return
	}
	routes := make([]config.ModelRoute, 0, len(rows))
	for _, r := range rows {
		routes = append(routes, store.ModelRouteFromRow(r))
	}
	config.ReplaceModels(routes)
	log.Printf("loaded %d model routes from DB", len(rows))
}

func ensureBootstrapToken() {
	ts, err := pool.AllTokens()
	if err != nil {
		log.Printf("warn: cannot load tokens: %v", err)
		return
	}
	if len(ts) > 0 {
		return
	}
	t, err := pool.CreateToken("bootstrap", "", 0, nil)
	if err != nil {
		log.Printf("warn: cannot create bootstrap token: %v", err)
		return
	}
	fmt.Println("==================================================")
	fmt.Println(" Bootstrap gateway token created (shown ONCE):")
	fmt.Printf("   %s\n", t.Token)
	fmt.Println(" Save this token now; only its preview is stored.")
	fmt.Println("==================================================")
}
