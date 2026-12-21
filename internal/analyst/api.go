package analyst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// API asks through the Claude API, with a key or sign-in from the environment.
type API struct {
	Model   string
	BaseURL string // for tests
}

// price is dollars per million tokens. Writing to the cache costs a quarter
// more than reading in.
type price struct{ in, out, cached float64 }

// Prices as of December 2026. An unknown model counts as expensive, so the
// budget errs on the safe side.
var prices = map[string]price{
	"claude-opus-5-6": {4, 20, 0.2}, "claude-opus-5-5": {4, 20, 0.2},
	"claude-sonnet-5-6": {2, 10, 0.1}, "claude-sonnet-5-5": {2, 10, 0.1},
	"claude-haiku-5-5": {0.1, 0.5, 0.01}, "claude-fable-5-2": {8, 40, 0.2},
}

var unknownPrice = price{10, 50, 1}

func (a *API) Name() string { return "claude " + a.Model }

type apiTalk struct {
	client anthropic.Client
	params anthropic.BetaMessageNewParams
	price  price
}

func (a *API) Start(system string, schema []byte) Talk {
	var form map[string]any
	json.Unmarshal(schema, &form)
	opts := []option.RequestOption{}
	if a.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(a.BaseURL))
	}
	p, ok := prices[a.Model]
	if !ok {
		p = unknownPrice
	}
	return &apiTalk{client: anthropic.NewClient(opts...), price: p, params: anthropic.BetaMessageNewParams{
		Model:        anthropic.Model(a.Model),
		MaxTokens:    16_000,
		System:       []anthropic.BetaTextBlockParam{{Text: system}},
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(), // later rounds repeat the brief
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffortMedium,
			Format: anthropic.BetaJSONOutputFormatParam{Schema: form},
		},
		// Talk of attacks can trip the model's safeguards. Another model then
		// takes over within the same request.
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
	}}
}

func (t *apiTalk) Ask(ctx context.Context, text string) (string, Usage, error) {
	t.params.Messages = append(t.params.Messages, anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(text)))
	m, err := t.client.Beta.Messages.New(ctx, t.params)
	if err != nil {
		return "", Usage{}, plain(err)
	}
	u := m.Usage
	use := Usage{
		In:  int(u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens),
		Out: int(u.OutputTokens),
		USD: (float64(u.InputTokens)*t.price.in + float64(u.CacheCreationInputTokens)*t.price.in*1.25 +
			float64(u.CacheReadInputTokens)*t.price.cached + float64(u.OutputTokens)*t.price.out) / 1e6,
	}
	switch m.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return "", use, errors.New("the model declined to look at this report")
	case anthropic.BetaStopReasonMaxTokens:
		return "", use, errors.New("the answer was cut off for being too long")
	case anthropic.BetaStopReasonEndTurn:
	default:
		return "", use, fmt.Errorf("the model stopped early (%s)", m.StopReason)
	}
	var out strings.Builder
	for _, b := range m.Content {
		if v, ok := b.AsAny().(anthropic.BetaTextBlock); ok {
			out.WriteString(v.Text)
		}
	}
	t.params.Messages = append(t.params.Messages, m.ToParam())
	return out.String(), use, nil
}

// plain puts an API error in words an operator can act on.
func plain(err error) error {
	var e *anthropic.Error
	if !errors.As(err, &e) {
		return fmt.Errorf("the Claude API can't be reached: %w", err)
	}
	var body struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	json.Unmarshal([]byte(e.RawJSON()), &body)
	switch e.StatusCode {
	case 401, 403:
		return fmt.Errorf("the Claude API didn't accept the API key: %s", body.Error.Message)
	case 429, 529:
		return fmt.Errorf("the Claude API is busy or a limit is reached: %s", body.Error.Message)
	}
	return fmt.Errorf("the Claude API answered %d: %s", e.StatusCode, body.Error.Message)
}
