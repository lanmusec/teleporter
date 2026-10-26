package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lanmusec/teleporter/center/internal/store"
)

const maxDisplayNameLen = 64

var errInvalidDisplayName = errors.New("invalid display_name")

type displayNameRequest struct {
	DisplayName string `json:"display_name"`
}

// normalizeDisplayName validates a center-managed relay/gateway label. An empty
// name clears the label; callers fall back to region + short PeerID in the UI.
func normalizeDisplayName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", nil
	}
	if utf8.RuneCountInString(name) > maxDisplayNameLen {
		return "", fmt.Errorf("%w: must be at most %d characters", errInvalidDisplayName, maxDisplayNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: must not contain control characters", errInvalidDisplayName)
		}
	}
	return name, nil
}

// decodeDisplayNameBody accepts an optional JSON object {"display_name": "..."}.
// An empty body (and an empty object) means "clear/unnamed".
func decodeDisplayNameBody(w http.ResponseWriter, r *http.Request) (string, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		return "", err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return "", nil
	}
	if string(data) == "null" {
		return "", errors.New("body must be an object")
	}
	var req displayNameRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return "", err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", errors.New("trailing JSON data")
	}
	return normalizeDisplayName(req.DisplayName)
}

// writeDisplayNameError maps shared display-name errors to API responses.
func writeDisplayNameError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNameConflict):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":   "display_name_conflict",
			"message": err.Error(),
		})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	}
}

// writeDisplayNameDecodeError keeps malformed/unknown JSON as invalid_json while
// returning invalid_display_name for a syntactically valid but invalid label.
func writeDisplayNameDecodeError(w http.ResponseWriter, err error) {
	code := "invalid_json"
	if errors.Is(err, errInvalidDisplayName) {
		code = "invalid_display_name"
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "message": err.Error()})
}
