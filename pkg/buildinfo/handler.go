// SPDX-License-Identifier: BUSL-1.1

package buildinfo

import (
	"encoding/json"
	"maps"
	"net/http"
)

// Path is where every product serves the build document.
const Path = "/__version"

// Handler serves the /__version document: the four [Info] fields plus whatever
// extra returns (a product's tlsFingerprint, say). It needs no authentication
// by design, since operators verify a deployment without holding a session.
// Only GET and HEAD are served; anything else is a 405 with an Allow header.
//
// info and extra are called per request, so a late-bound value such as a
// certificate fingerprint is read when asked. extra may be nil, and a key in it
// never replaces one of the four contract keys.
func Handler(info func() Info, extra func() map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		i := info()
		doc := map[string]string{}
		if extra != nil {
			maps.Copy(doc, extra())
		}
		doc["version"] = i.Version
		doc["commit"] = i.Commit
		doc["buildTime"] = i.BuildTime
		doc["uiBuildHash"] = i.UIBuildHash

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(doc)
	})
}
