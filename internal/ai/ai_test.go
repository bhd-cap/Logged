package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClaudeRequestAndRefusal(t *testing.T) {
	var body map[string]any
	var hdr http.Header
	reply := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"  Lateral movement from WS-01.  "}],"stop_reason":"end_turn","stop_details":null,"usage":{"input_tokens":120,"output_tokens":40}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		body = nil
		json.Unmarshal(b, &body)
		if r.Header.Get("Authorization") != "Bearer sk-test" { // the SDK sends the key as a bearer token
			w.WriteHeader(401)
			io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	p, err := New(Config{Provider: Anthropic, APIKey: "sk-test", BaseURL: srv.URL, Effort: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "Claude (claude-opus-5-5)" {
		t.Fatalf("default model: %s", p.Name())
	}
	res, err := p.Complete(context.Background(), Request{System: "You are a SOC analyst.", Prompt: "Summarize", Schema: map[string]any{"type": "object"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != "Lateral movement from WS-01." || res.InputTokens != 120 || res.OutputTokens != 40 {
		t.Fatalf("response: %+v", res)
	}
	if body["model"] != "claude-opus-5-5" || body["max_tokens"].(float64) != 16000 || body["fallbacks"] != "default" {
		t.Fatalf("body: %v", body)
	}
	oc := body["output_config"].(map[string]any)
	if oc["effort"] != "medium" || oc["format"] == nil || body["thinking"] != nil {
		t.Fatalf("output_config: %v", body)
	}
	if !strings.Contains(hdr.Get("Anthropic-Beta"), "server-side-fallback-2026-07-01") || hdr.Get("Anthropic-Version") == "" {
		t.Fatalf("headers: %v", hdr)
	}
	if sys := body["system"].([]any); sys[0].(map[string]any)["text"] != "You are a SOC analyst." {
		t.Fatalf("system: %v", body["system"])
	}

	// a refusal is an error the caller can show, not empty text
	reply = `{"id":"msg_2","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber","explanation":"Declined."},"usage":{"input_tokens":10,"output_tokens":0}}`
	_, err = p.Complete(context.Background(), Request{Prompt: "x"})
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Category != "cyber" {
		t.Fatalf("refusal: %v", err)
	}

	// models without server-side fallback don't get the parameter
	p2, _ := New(Config{Provider: Anthropic, APIKey: "sk-test", BaseURL: srv.URL, Model: "claude-haiku-5-5"})
	reply = strings.Replace(`{"id":"m","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","stop_details":null,"usage":{"input_tokens":1,"output_tokens":1}}`, "", "", 1)
	if _, err := p2.Complete(context.Background(), Request{Prompt: "x"}); err != nil || body["fallbacks"] != nil || body["output_config"] != nil {
		t.Fatalf("haiku request: %v %v", err, body)
	}

	bad, _ := New(Config{Provider: Anthropic, APIKey: "wrong", BaseURL: srv.URL})
	if _, err := bad.Complete(context.Background(), Request{Prompt: "x"}); err == nil || !strings.Contains(err.Error(), "refused the API key") {
		t.Fatalf("bad key: %v", err)
	}
	if _, err := New(Config{Provider: Anthropic}); err == nil {
		t.Fatal("no key accepted")
	}
	if _, err := New(Config{Provider: Anthropic, APIKey: "k", Effort: "turbo"}); err == nil {
		t.Fatal("bad effort accepted")
	}
}

func TestOpenAICompatibleProviders(t *testing.T) {
	var calls []map[string]any
	var auth, title string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, title = r.Header.Get("Authorization"), r.Header.Get("X-Title")
		switch r.URL.Path {
		case "/v1/models":
			io.WriteString(w, `{"data":[{"id":"qwen3:14b"},{"id":"llama3.3:70b","name":"Llama 3.3 70B"}]}`)
		case "/v1/chat/completions":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			calls = append(calls, b)
			if b["model"] == "missing" {
				w.WriteHeader(404)
				io.WriteString(w, `{"error":{"message":"model not found"}}`)
				return
			}
			if b["response_format"] != nil {
				w.WriteHeader(400) // this server doesn't support JSON mode
				io.WriteString(w, `{"error":{"message":"response_format unsupported"}}`)
				return
			}
			io.WriteString(w, `{"model":"qwen3:14b","choices":[{"message":{"role":"assistant","content":"<think>user wants json</think>\n{\"query\":\"action:deny\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":50,"completion_tokens":9}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	local, err := New(Config{Provider: Local, BaseURL: srv.URL + "/v1/", Model: "qwen3:14b"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := local.Complete(context.Background(), Request{System: "sys", Prompt: "deny events", JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != `{"query":"action:deny"}` || ExtractJSON("Here:\n```json\n"+res.Text+"\n```") != res.Text || res.InputTokens != 50 {
		t.Fatalf("local: %+v", res)
	}
	if len(calls) != 2 || calls[0]["response_format"] == nil || calls[1]["response_format"] != nil || auth != "" {
		t.Fatalf("json mode retry: %v auth=%q", calls, auth)
	}
	msgs := calls[1]["messages"].([]any)
	if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" {
		t.Fatalf("messages: %v", msgs)
	}
	models, err := local.Models(context.Background())
	if err != nil || len(models) != 2 || models[0].ID != "llama3.3:70b" {
		t.Fatalf("models: %v %v", models, err)
	}
	or, _ := New(Config{Provider: OpenRouter, BaseURL: srv.URL + "/v1", APIKey: "or-key", Model: "missing"})
	if _, err := or.Complete(context.Background(), Request{Prompt: "x"}); err == nil || !strings.Contains(err.Error(), "doesn't have model") {
		t.Fatalf("missing model: %v", err)
	}
	if auth != "Bearer or-key" || title != "Logged" {
		t.Fatalf("openrouter headers: %q %q", auth, title)
	}
	if _, err := New(Config{Provider: OpenRouter, Model: "x"}); err == nil {
		t.Fatal("openrouter without key accepted")
	}
	if _, err := New(Config{Provider: Local}); err == nil {
		t.Fatal("local without model accepted")
	}
}
