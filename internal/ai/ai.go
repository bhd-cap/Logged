// Package ai is Logged's hook to large language models. One interface covers
// Claude (Anthropic API, through the official Go SDK), OpenRouter, and local
// models behind an OpenAI-compatible server (Ollama, LM Studio, vLLM,
// llama.cpp). Features (incident summaries, plain-English search) build a
// prompt and call Complete; they never act on the answer by themselves.
package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Provider names.
const (
	Anthropic  = "anthropic"
	OpenRouter = "openrouter"
	Local      = "local" // any OpenAI-compatible endpoint
)

// DefaultModel per provider ("" = the user must pick one).
var DefaultModel = map[string]string{Anthropic: "claude-opus-5-5"}

// DefaultBaseURL per provider.
var DefaultBaseURL = map[string]string{
	Anthropic:  "https://api.anthropic.com",
	OpenRouter: "https://openrouter.ai/api/v1",
	Local:      "http://localhost:11434/v1", // Ollama; LM Studio uses :1234/v1, vLLM :8000/v1
}

// Config selects and configures a provider.
type Config struct {
	Provider string
	Model    string
	BaseURL  string
	APIKey   string
	// Effort is Claude's effort level (low, medium, high, xhigh, max); ""
	// leaves the model's default. Ignored by other providers.
	Effort    string
	MaxTokens int
	Timeout   time.Duration
}

// Request is one completion.
type Request struct {
	System string
	Prompt string
	// JSON asks for a JSON object answer. With Schema set, providers that
	// support structured outputs enforce it.
	JSON   bool
	Schema map[string]any
}

// Response is the model's answer and what it cost.
type Response struct {
	Text         string `json:"text"`
	Model        string `json:"model"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
}

// Refusal: the model declined (Claude's safety classifiers, after any fallback).
type Refusal struct{ Category, Explanation string }

func (r *Refusal) Error() string {
	msg := "the model declined this request"
	if r.Category != "" {
		msg += " (" + r.Category + ")"
	}
	if r.Explanation != "" {
		msg += ": " + r.Explanation
	}
	return msg
}

// Model is an entry from a provider's model list.
type Model struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Provider is the hook every feature calls.
type Provider interface {
	Complete(ctx context.Context, req Request) (*Response, error)
	Models(ctx context.Context) ([]Model, error)
	Name() string // "Claude (claude-opus-5-5)", for audit and the UI
}

// New builds a provider.
func New(cfg Config) (Provider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL[cfg.Provider]
	}
	if cfg.Model == "" {
		cfg.Model = DefaultModel[cfg.Provider]
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 16000 // room for adaptive thinking plus the answer
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Minute
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	switch cfg.Provider {
	case Anthropic:
		if cfg.APIKey == "" {
			return nil, errors.New("Claude needs an Anthropic API key")
		}
		switch cfg.Effort {
		case "", "low", "medium", "high", "xhigh", "max":
		default:
			return nil, fmt.Errorf("unknown effort %q", cfg.Effort)
		}
		return newClaude(cfg), nil
	case OpenRouter:
		if cfg.APIKey == "" {
			return nil, errors.New("OpenRouter needs an API key")
		}
		if cfg.Model == "" {
			return nil, errors.New("choose an OpenRouter model")
		}
		return newOpenAICompat(cfg, "OpenRouter"), nil
	case Local:
		if cfg.Model == "" {
			return nil, errors.New("choose a model served by the local endpoint")
		}
		return newOpenAICompat(cfg, "Local model"), nil
	}
	return nil, fmt.Errorf("unknown AI provider %q", cfg.Provider)
}

// ExtractJSON returns the outermost JSON object in a model's answer, for
// providers without structured outputs (code fences and chatter around it
// are ignored).
func ExtractJSON(s string) string {
	i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}')
	if i < 0 || j < i {
		return ""
	}
	return s[i : j+1]
}
