package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// claude calls the Anthropic Messages API through the official Go SDK.
type claude struct {
	cfg    Config
	client anthropic.Client
}

func newClaude(cfg Config) *claude {
	// The configured URL always wins over ANTHROPIC_BASE_URL in the
	// environment: it's api.anthropic.com unless an admin set a gateway.
	opts := []option.RequestOption{option.WithAPIKey(cfg.APIKey), option.WithBaseURL(cfg.BaseURL), option.WithRequestTimeout(cfg.Timeout)}
	return &claude{cfg: cfg, client: anthropic.NewClient(opts...)}
}

func (c *claude) Name() string { return "Claude (" + c.cfg.Model + ")" }

// serverFallback reports whether the model takes server-side refusal
// fallbacks. Security text (malware names, exploit chains, attacker
// commands) can trip a safety classifier on a benign SOC request; with
// fallbacks on, a declined request is answered by the model Anthropic
// recommends for that category instead of failing.
func serverFallback(model string) bool {
	for _, p := range []string{"claude-opus-5", "claude-fable-5", "claude-mythos-5", "claude-sonnet-5-5"} {
		if strings.HasPrefix(model, p) {
			return true
		}
	}
	return false
}

func (c *claude) Complete(ctx context.Context, req Request) (*Response, error) {
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(c.cfg.Model),
		MaxTokens: int64(c.cfg.MaxTokens),
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(req.Prompt))},
	}
	if req.System != "" {
		params.System = []anthropic.BetaTextBlockParam{{Text: req.System}}
	}
	if c.cfg.Effort != "" {
		params.OutputConfig.Effort = anthropic.BetaOutputConfigEffort(c.cfg.Effort)
	}
	if req.Schema != nil {
		params.OutputConfig.Format = anthropic.BetaJSONOutputFormatParam{Schema: req.Schema}
	}
	if serverFallback(c.cfg.Model) {
		params.Betas = append(params.Betas, anthropic.AnthropicBetaServerSideFallback2026_07_01)
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	msg, err := c.client.Beta.Messages.New(ctx, params)
	if err != nil {
		return nil, describeAnthropicError(err)
	}
	if msg.StopReason == anthropic.BetaStopReasonRefusal {
		return nil, &Refusal{Category: string(msg.StopDetails.Category), Explanation: msg.StopDetails.Explanation}
	}
	var b strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			b.WriteString(t.Text)
		}
	}
	out := &Response{Text: strings.TrimSpace(b.String()), Model: string(msg.Model), InputTokens: msg.Usage.InputTokens, OutputTokens: msg.Usage.OutputTokens}
	if msg.StopReason == anthropic.BetaStopReasonMaxTokens && out.Text == "" {
		return nil, errors.New("the model ran out of room before answering; raise the token limit")
	}
	return out, nil
}

func (c *claude) Models(ctx context.Context) ([]Model, error) {
	var out []Model
	pager := c.client.Models.ListAutoPaging(ctx, anthropic.ModelListParams{})
	for pager.Next() {
		m := pager.Current()
		out = append(out, Model{ID: m.ID, Name: m.DisplayName})
		if len(out) >= 200 {
			break
		}
	}
	if err := pager.Err(); err != nil {
		return nil, describeAnthropicError(err)
	}
	return out, nil
}

// describeAnthropicError turns API errors into something an admin can act on.
func describeAnthropicError(err error) error {
	var apierr *anthropic.Error
	if errors.As(err, &apierr) {
		switch apierr.StatusCode {
		case 401, 403:
			return fmt.Errorf("Anthropic refused the API key (%d)", apierr.StatusCode)
		case 404:
			return errors.New("Anthropic doesn't know that model; check the model ID")
		case 429:
			return errors.New("Anthropic rate limit reached; try again shortly")
		case 529:
			return errors.New("Anthropic is overloaded right now; try again shortly")
		default:
			return fmt.Errorf("Anthropic API error %d (request %s)", apierr.StatusCode, apierr.RequestID)
		}
	}
	return fmt.Errorf("couldn't reach the Anthropic API: %w", err)
}
