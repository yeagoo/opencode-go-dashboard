// Package version exposes the build version of the opencode-go-dashboard gateway
// and resolves the latest published GitHub release so the admin panel can report
// whether an update is available.
//
// Version is overridable at build time via ldflags:
//
//	go build -ldflags "-X github.com/yeagoo/opencode-go-dashboard/version.Version=v2.0.0"
package version

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version is the current build version. Override at build time via ldflags.
var Version = "v2.0.0-dev"

// Repo is the GitHub "owner/name" identifier of the source repository.
const Repo = "yeagoo/opencode-go-dashboard"

// GitHubURL returns the canonical HTTPS URL of the repository.
func GitHubURL() string {
	return "https://github.com/" + Repo
}

// LatestRelease describes the most recent published GitHub release.
type LatestRelease struct {
	Tag         string `json:"tag"`
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
}

// FetchLatestRelease fetches the latest GitHub release for Repo. Results are
// cached for cacheTTL to stay well within GitHub's unauthenticated rate limit.
func FetchLatestRelease(ctx context.Context) (LatestRelease, error) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if !cacheTime.IsZero() && time.Since(cacheTime) < cacheTTL && cacheErr == nil {
		return cacheRelease, nil
	}

	rel, err := fetchLatestRelease(ctx)
	cacheRelease = rel
	cacheErr = err
	cacheTime = time.Now()
	return rel, err
}

const cacheTTL = time.Hour

var (
	cacheMu      sync.Mutex
	cacheRelease LatestRelease
	cacheErr     error
	cacheTime    time.Time
)

func fetchLatestRelease(ctx context.Context) (LatestRelease, error) {
	url := "https://api.github.com/repos/" + Repo + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return LatestRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "opencode-go-dashboard/"+Version)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return LatestRelease{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return LatestRelease{}, fmt.Errorf("github: unexpected status %d", resp.StatusCode)
	}

	var body struct {
		TagName     string `json:"tag_name"`
		Name        string `json:"name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return LatestRelease{}, err
	}
	return LatestRelease{
		Tag:         body.TagName,
		Name:        body.Name,
		HTMLURL:     body.HTMLURL,
		PublishedAt: body.PublishedAt,
	}, nil
}

// Compare returns -1, 0, or 1 depending on whether semver tag a is less than,
// equal to, or greater than b.
func Compare(a, b string) int {
	an, aok := parseSemver(a)
	bn, bok := parseSemver(b)
	if !aok || !bok {
		return strings.Compare(a, b)
	}
	for i := 0; i < 3; i++ {
		if an[i] != bn[i] {
			if an[i] < bn[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseSemver(tag string) ([3]int, bool) {
	var out [3]int
	s := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
