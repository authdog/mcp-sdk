package authdogmcp

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"time"
)

func isRetryableStatus(status int) bool {
	return status == 502 || status == 503 || status == 504
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// withRetry runs an idempotent request, retrying transient failures (timeouts,
// 502, 503, 504) with bounded, jittered exponential backoff. A 401 or any
// other status, and a cancelled caller context, are never retried.
func (v *Verifier) withRetry(ctx context.Context, run func() (int, []byte, error)) (int, []byte, error) {
	max := v.cfg.MaxRetries
	if max < 0 {
		max = 0
	}
	base := v.cfg.RetryBaseDelay
	if base <= 0 {
		base = defaultRetryDelay
	}
	for attempt := 0; ; attempt++ {
		status, body, err := run()
		retryable := false
		if err != nil {
			retryable = ctx.Err() == nil && isTimeout(err)
		} else {
			retryable = isRetryableStatus(status)
		}
		if !retryable || attempt >= max {
			return status, body, err
		}
		shift := attempt
		if shift > 20 {
			shift = 20
		}
		delay := time.Duration(float64(base<<uint(shift)) * (0.5 + rand.Float64()/2))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, nil, ctx.Err()
		case <-timer.C:
		}
	}
}
