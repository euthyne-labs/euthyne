//go:build live

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type mockRequests struct {
	mu   sync.Mutex
	seen []string
}

func (m *mockRequests) add(line string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen = append(m.seen, line)
}

func (m *mockRequests) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.seen, "\n")
}

type claudeStep struct {
	tool  string
	input map[string]any
}

func mockAnthropic(t *testing.T, repo string) (*httptest.Server, *mockRequests) {
	t.Helper()
	return mockAnthropicScript(t, liveBlockMarker, []claudeStep{
		{"Bash", map[string]any{"command": "echo hello-from-mock", "description": "Echo"}},
		{"Write", map[string]any{"file_path": filepath.Join(repo, "notes.txt"), "content": "written by the mock model\n"}},
	})
}

func mockAnthropicScript(t *testing.T, marker string, steps []claudeStep) (*httptest.Server, *mockRequests) {
	t.Helper()
	log := &mockRequests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r.Method + " " + r.URL.Path)
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), marker) {
			log.add("saw " + marker)
		}
		if strings.HasSuffix(r.URL.Path, "/messages/count_tokens") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"input_tokens":10}`))
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/messages") {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
			Tools  []struct {
				Name string `json:"name"`
			} `json:"tools"`
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &body)
		results := 0
		for _, m := range body.Messages {
			var blocks []struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(m.Content, &blocks) != nil {
				continue
			}
			for _, b := range blocks {
				if b.Type == "tool_result" {
					results++
				}
			}
		}
		has := func(name string) bool {
			for _, tool := range body.Tools {
				if tool.Name == name {
					return true
				}
			}
			return false
		}
		var block map[string]any
		stop := "end_turn"
		switch {
		case len(body.Tools) == 0:
			block = map[string]any{"type": "text", "text": "mock"}
		case results < len(steps) && has(steps[results].tool):
			block, stop = map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_mock_%d", results+1), "name": steps[results].tool, "input": steps[results].input}, "tool_use"
		default:
			block = map[string]any{"type": "text", "text": "done"}
		}
		usage := map[string]any{"input_tokens": 1000, "cache_read_input_tokens": 200, "output_tokens": 40}
		message := map[string]any{"id": "msg_mock", "type": "message", "role": "assistant", "model": body.Model, "stop_reason": stop, "stop_sequence": nil, "usage": usage}
		if !body.Stream {
			message["content"] = []any{block}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(message)
			return
		}
		start := map[string]any{"id": "msg_mock", "type": "message", "role": "assistant", "model": body.Model, "content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": usage}
		empty, delta := map[string]any{}, map[string]any{}
		for k, v := range block {
			empty[k] = v
		}
		switch block["type"] {
		case "tool_use":
			empty["input"] = map[string]any{}
			encoded, _ := json.Marshal(block["input"])
			delta = map[string]any{"type": "input_json_delta", "partial_json": string(encoded)}
		default:
			empty["text"] = ""
			delta = map[string]any{"type": "text_delta", "text": block["text"]}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ev := range []struct {
			name string
			data map[string]any
		}{
			{"message_start", map[string]any{"type": "message_start", "message": start}},
			{"content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": empty}},
			{"content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": delta}},
			{"content_block_stop", map[string]any{"type": "content_block_stop", "index": 0}},
			{"message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 40}}},
			{"message_stop", map[string]any{"type": "message_stop"}},
		} {
			data, _ := json.Marshal(ev.data)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.name, data)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, log
}
