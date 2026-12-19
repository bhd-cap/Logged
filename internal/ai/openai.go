package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// openAICompat speaks the OpenAI chat-completions protocol, which OpenRouter
// and local model servers (Ollama, LM Studio, vLLM, llama.cpp) all accept.
type openAICompat struct {
	cfg   Config
	label string
	hc    *http.Client
}

func newOpenAICompat(cfg Config, label string) *openAICompat {
	return &openAICompat{cfg: cfg, label: label, hc: &http.Client{Timeout: cfg.Timeout}}
}

func (o *openAICompat) Name() string { return o.label + " (" + o.cfg.Model + ")" }

func (o *openAICompat) headers(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	if o.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.cfg.APIKey)
	}
	if o.cfg.Provider == OpenRouter {
		req.Header.Set("X-Title", "Logged") // shows the app name in OpenRouter's activity log
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (o *openAICompat) post(ctx context.Context, body map[string]any) (int, []byte, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", o.cfg.BaseURL+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	o.headers(req)
	resp, err := o.hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("couldn't reach %s at %s: %w", o.label, o.cfg.BaseURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw, err
}

func (o *openAICompat) Complete(ctx context.Context, req Request) (*Response, error) {
	var msgs []chatMessage
	if req.System != "" {
		msgs = append(msgs, chatMessage{"system", req.System})
	}
	msgs = append(msgs, chatMessage{"user", req.Prompt})
	body := map[string]any{"model": o.cfg.Model, "messages": msgs, "max_tokens": o.cfg.MaxTokens, "stream": false}
	if req.JSON {
		body["response_format"] = map[string]string{"type": "json_object"}
	}
	status, raw, err := o.post(ctx, body)
	if err == nil && status == 400 && req.JSON {
		// some servers and models don't take response_format; ask again without it
		delete(body, "response_format")
		status, raw, err = o.post(ctx, body)
	}
	if err != nil {
		return nil, err
	}
	var r struct {
		Model   string `json:"model"`
		Choices []struct {
			Message      chatMessage `json:"message"`
			FinishReason string      `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Prompt     int64 `json:"prompt_tokens"`
			Completion int64 `json:"completion_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &r)
	if status != 200 || r.Error != nil || len(r.Choices) == 0 {
		msg := strings.TrimSpace(string(raw))
		if r.Error != nil {
			msg = r.Error.Message
		}
		switch status {
		case 401, 403:
			return nil, fmt.Errorf("%s refused the API key (%d)", o.label, status)
		case 404:
			return nil, fmt.Errorf("%s doesn't have model %q (%s)", o.label, o.cfg.Model, truncate(msg, 200))
		}
		return nil, fmt.Errorf("%s error %d: %s", o.label, status, truncate(msg, 300))
	}
	c := r.Choices[0]
	text := stripThinking(c.Message.Content)
	if text == "" && c.FinishReason == "length" {
		return nil, fmt.Errorf("%s ran out of room before answering; raise the token limit", o.label)
	}
	return &Response{Text: text, Model: firstNonEmpty(r.Model, o.cfg.Model), InputTokens: r.Usage.Prompt, OutputTokens: r.Usage.Completion}, nil
}

// stripThinking drops <think>…</think> blocks that reasoning models served
// locally (DeepSeek-R1, Qwen and others) put before their answer.
func stripThinking(s string) string {
	for {
		i := strings.Index(s, "<think>")
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], "</think>")
		if j < 0 {
			s = s[:i]
			break
		}
		s = s[:i] + s[i+j+len("</think>"):]
	}
	return strings.TrimSpace(s)
}

func (o *openAICompat) Models(ctx context.Context) ([]Model, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", o.cfg.BaseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	o.headers(req)
	resp, err := o.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("couldn't reach %s at %s: %w", o.label, o.cfg.BaseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s returned %d listing models", o.label, resp.StatusCode)
	}
	var r struct {
		Data []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&r); err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(r.Data))
	for _, m := range r.Data {
		out = append(out, Model{ID: m.ID, Name: m.Name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
