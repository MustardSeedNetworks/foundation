// SPDX-License-Identifier: BUSL-1.1

package lockout

import (
	"context"
	"sync"
	"time"
)

// verifyGate bounds concurrent password hashes with two caps, both applied
// before any username is looked at, so the outcome is the same for a real
// name and an invented one:
//
//   - per client: one address cannot hold more than perClient hashes at once,
//     so a flood from one place cannot crowd out anyone else; over it, the
//     request is refused at once.
//   - global backstop: bounds memory. A request over it waits up to wait for
//     a slot, then is refused.
//
// There is deliberately no pool reserved for the real username: that would
// make the answer depend on whether the name exists.
type verifyGate struct {
	slots     chan struct{}
	perClient int
	wait      time.Duration

	mu      sync.Mutex
	clients map[string]int
}

func newVerifyGate(perClient, global int, wait time.Duration) *verifyGate {
	return &verifyGate{
		slots:     make(chan struct{}, global),
		perClient: perClient,
		wait:      wait,
		clients:   make(map[string]int),
	}
}

// acquire reserves a hashing slot for client. The returned release must be
// called once the password check has finished; calling it twice frees one slot.
func (g *verifyGate) acquire(ctx context.Context, client string) (func(), error) {
	g.mu.Lock()
	if g.clients[client] >= g.perClient {
		g.mu.Unlock()
		return nil, ErrBusy
	}
	g.clients[client]++
	g.mu.Unlock()

	forget := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.clients[client]--; g.clients[client] <= 0 {
			delete(g.clients, client)
		}
	}

	timer := time.NewTimer(g.wait)
	defer timer.Stop()
	select {
	case g.slots <- struct{}{}:
	case <-timer.C:
		forget()
		return nil, ErrBusy
	case <-ctx.Done():
		forget()
		return nil, ErrBusy
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-g.slots
			forget()
		})
	}, nil
}
