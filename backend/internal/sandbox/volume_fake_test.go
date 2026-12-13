package sandbox

import (
	"encoding/json"
	"net/http"
	"strings"
)

// flowVolumeName is the work volume the fake reports for the test flow (flow "7").
const flowVolumeName = "pentagi-flow-7-work"

// serveVolumes answers the requests for work volumes, and for the volume a reaper finds left
// behind. It reports whether it answered. The fake gives every volume the label volumeLabel,
// which tests change to simulate a volume the driver did not make.
func (f *fakeEngine) serveVolumes(w http.ResponseWriter, r *http.Request, path string, body []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	label := f.volumeLabel
	switch {
	case r.Method == http.MethodPost && path == "/volumes/create":
		f.volumeCreateBody = body
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Name":   flowVolumeName,
			"Labels": map[string]string{flowLabel: label},
		})
	case r.Method == http.MethodGet && path == "/volumes":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Volumes":  []map[string]any{{"Name": "orphan-vol", "Labels": map[string]string{flowLabel: "old"}}},
			"Warnings": nil,
		})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/volumes/"):
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Name":   strings.TrimPrefix(path, "/volumes/"),
			"Labels": map[string]string{flowLabel: label},
		})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/volumes/"):
		w.WriteHeader(http.StatusNoContent)
	default:
		return false
	}
	return true
}

// volumeCreate returns the recorded volume create body.
func (f *fakeEngine) volumeCreate() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.volumeCreateBody
}

// callIndex returns the position of the first recorded call that contains part, or -1.
func (f *fakeEngine) callIndex(part string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		if strings.Contains(c, part) {
			return i
		}
	}
	return -1
}
