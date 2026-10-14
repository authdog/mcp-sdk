package authdogmcp

import (
	"context"
	"sync"
)

// flight shares one in-flight operation between concurrent callers. The
// operation runs detached from any single caller's cancellation (it is bounded
// by the HTTP timeout), while each caller can still stop waiting via its own
// context.
type flight struct {
	mu   sync.Mutex
	call *flightCall
}

type flightCall struct {
	done chan struct{}
	err  error
}

func (f *flight) do(ctx context.Context, fn func(context.Context) error) error {
	f.mu.Lock()
	c := f.call
	if c == nil {
		c = &flightCall{done: make(chan struct{})}
		f.call = c
		go func() {
			c.err = fn(context.WithoutCancel(ctx))
			f.mu.Lock()
			f.call = nil
			f.mu.Unlock()
			close(c.done)
		}()
	}
	f.mu.Unlock()

	select {
	case <-c.done:
		return c.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
