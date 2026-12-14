// SPDX-License-Identifier: BUSL-1.1

package oidc

import "time"

// SetNow replaces the provider's clock.
func SetNow(p *Provider, now func() time.Time) { p.now = now }

// SetMinKeyRefetch replaces the JWKS refetch throttle.
func SetMinKeyRefetch(p *Provider, d time.Duration) { p.keys.minRefetch = d }
