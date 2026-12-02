package pool

import (
	"log"
	"sync"

	"github.com/yeagoo/opencode-go-dashboard/store"
)

// QuotaCheckResult holds the outcome of checking one key's credential/quota validity.
type QuotaCheckResult struct {
	KeyID      uint
	KeyPreview string
	Channel    string
	Expired    bool
	Error      error
}

// QuotaChecker inspects a single key's official quota/auth status.
type QuotaChecker func(k store.Key) (expired bool, err error)

// CheckGroupQuotas checks quota validity for every enabled key matching channelOrGroup
// with bounded concurrency, disabling credentials reported as definitively invalid.
func CheckGroupQuotas(_ *Picker, channelOrGroup string, check QuotaChecker, maxConcurrency int) []QuotaCheckResult {
	if maxConcurrency <= 0 {
		maxConcurrency = 8
	}

	keys := store.ListEnabledKeys(channelOrGroup)
	if len(keys) == 0 {
		return nil
	}

	results := make([]QuotaCheckResult, len(keys))
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup

	for i, k := range keys {
		wg.Add(1)
		go func(idx int, key store.Key) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			expired, err := check(key)
			results[idx] = QuotaCheckResult{
				KeyID:      key.ID,
				KeyPreview: key.ValuePreview,
				Channel:    key.Channel,
				Expired:    expired,
				Error:      err,
			}
			if expired {
				store.DisableKey(key.ID, "credential expired or revoked")
				log.Printf("quota check: key %d (%s) credential expired — disabled", key.ID, key.Channel)
			}
		}(i, k)
	}

	wg.Wait()
	return results
}

// SummaryQuotaResults tallies a batch of QuotaCheckResult for logging.
func SummaryQuotaResults(results []QuotaCheckResult) (total, expired, errors int) {
	for _, r := range results {
		total++
		if r.Expired {
			expired++
		}
		if r.Error != nil {
			errors++
		}
	}
	return
}
