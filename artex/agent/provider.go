// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the PostgreSQL graph.
//
// LLM calls are routed through local subscription CLI providers:
//   - claude-code (`claude -p`)
//   - gemini-cli  (`gemini --output-format stream-json`)
//   - codex-cli   (`codex exec --json`)
//   - grok-cli    (`grok --prompt-file <path> --output-format streaming-json`)
package agent

import (
	"context"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

// Config describes a local CLI LLM provider profile.
type Config struct {
	// Format selects the local CLI provider backend:
	// "claude-code" (default when empty), "gemini-cli", "codex-cli", or "grok-cli".
	Format string
	// Model is the model alias or full model ID for the selected CLI provider
	// (e.g. "sonnet", "gemini-2.5-pro", "gpt-5.4", "grok-4.5").
	Model string
	// CLIPath optionally overrides the path to the CLI binary. Empty means
	// auto-detect via env override, PATH, and standard installation paths.
	CLIPath string
	// Proxy routes CLI outbound requests through the given proxy URL
	// (http/https/socks5, optionally with user:pass@ credentials). Empty = direct.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using this provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int
	// ThinkingType controls extended thinking toggle:
	//   "" = Claude Code default; "disabled" = explicitly disable; "enabled" = enable.
	ThinkingType string
	// ReasoningEffort sets the Claude Code `--effort` flag:
	//   "" = CLI default; "low" / "medium" / "high" / "xhigh" / "max".
	ReasoningEffort string
	// Stream selects streaming (`true`, default) vs atomic `Complete` (`false`).
	Stream bool
	// MaxTokens caps a single reply's output tokens (via CLAUDE_CODE_MAX_OUTPUT_TOKENS).
	// 0 = let Claude Code CLI decide.
	MaxTokens int
	// Retry carries the resolved retry parameters for this profile.
	Retry RetryConfig
}

// RetryConfig holds per-provider retry parameters.
// Attempts semantics: 0 = built-in default; negative = disabled; >0 = exact count.
// Interval semantics: 0 = exponential backoff; >0 = fixed wait interval.
type RetryConfig struct {
	ConnectAttempts int
	ConnectInterval time.Duration
	EmptyAttempts   int
	EmptyInterval   time.Duration
	StreamAttempts  int
	StreamInterval  time.Duration
}

// compaction window resolution bounds (in K tokens).
const (
	defaultWindowK = 200  // unset → assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens
)

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from ContextWindowK (clamped to [32K, 1M]).
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens.
func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	return &compaction.Config{ContextWindow: windowTokens}
}

// FromEnv resolves a default local CLI provider config from the environment:
//
//	ARTEX_LLM_FORMAT                         = claude-code (default) | gemini-cli | codex-cli | grok-cli
//	ARTEX_LLM_MODEL / ARTEX_CLAUDE_MODEL     = model alias/id (defaults per format)
//	ARTEX_CLAUDE_BIN / ARTEX_GEMINI_BIN / ARTEX_CODEX_BIN / ARTEX_GROK_BIN = optional binary path
//	ARTEX_CLAUDE_EFFORT / ARTEX_LLM_EFFORT   = optional reasoning effort level
//	ARTEX_LLM_PROXY                          = optional proxy URL
//	ARTEX_LLM_STREAM                         = false/0/off to disable streaming
//
// Returns ok=true whenever a usable binary is found for the selected format.
func FromEnv() (Config, bool) {
	format := NormalizeFormat(os.Getenv("ARTEX_LLM_FORMAT"))
	model := strings.TrimSpace(os.Getenv("ARTEX_LLM_MODEL"))
	var cliPath string
	switch format {
	case FormatGeminiCLI:
		if model == "" {
			model = strings.TrimSpace(os.Getenv("ARTEX_GEMINI_MODEL"))
		}
		cliPath = strings.TrimSpace(os.Getenv("ARTEX_GEMINI_BIN"))
		if _, err := ResolveGeminiCLI(cliPath); err != nil {
			return Config{}, false
		}
	case FormatCodexCLI:
		if model == "" {
			model = strings.TrimSpace(os.Getenv("ARTEX_CODEX_MODEL"))
		}
		cliPath = strings.TrimSpace(os.Getenv("ARTEX_CODEX_BIN"))
		if _, err := ResolveCodexCLI(cliPath); err != nil {
			return Config{}, false
		}
	case FormatGrokCLI:
		if model == "" {
			model = strings.TrimSpace(os.Getenv("ARTEX_GROK_MODEL"))
		}
		cliPath = strings.TrimSpace(os.Getenv("ARTEX_GROK_BIN"))
		if _, err := ResolveGrokCLI(cliPath); err != nil {
			return Config{}, false
		}
	default:
		if m := strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_MODEL")); m != "" {
			model = m
		}
		cliPath = strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_BIN"))
		if _, err := ResolveClaudeCLI(cliPath); err != nil {
			return Config{}, false
		}
	}
	if model == "" {
		model = DefaultModelForFormat(format)
	}
	effort := strings.TrimSpace(os.Getenv("ARTEX_LLM_EFFORT"))
	if effort == "" {
		effort = strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_EFFORT"))
	}
	return Config{
		Format:          format,
		Model:           model,
		CLIPath:         cliPath,
		Proxy:           strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
		ReasoningEffort: effort,
		Stream:          !isFalsy(os.Getenv("ARTEX_LLM_STREAM")),
	}, true
}

// ConfigFrom builds a Claude Code Config from UI/DB-provided strings.
func ConfigFrom(model, cliPath, proxy string) Config {
	return ConfigFromFormat(FormatClaudeCode, model, cliPath, proxy)
}

// ConfigFromFormat builds a local CLI Config for the specified format
// ("claude-code", "gemini-cli", "codex-cli", or "grok-cli", defaulting to "claude-code").
func ConfigFromFormat(format, model, cliPath, proxy string) Config {
	f := NormalizeFormat(format)
	c := Config{
		Format:  f,
		Model:   strings.TrimSpace(model),
		CLIPath: strings.TrimSpace(cliPath),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true,
	}
	if c.Model == "" {
		c.Model = DefaultModelForFormat(f)
	}
	return c
}

func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the normalized provider identifier ("claude-code", "gemini-cli", "codex-cli", or "grok-cli").
func (c Config) Provider() string {
	return NormalizeFormat(c.Format)
}

// NewProvider builds an llm.Provider for the configured local CLI backend.
func (c Config) NewProvider() (llm.Provider, error) {
	switch c.Provider() {
	case FormatGeminiCLI:
		return NewGeminiCLIProvider(c)
	case FormatCodexCLI:
		return NewCodexCLIProvider(c)
	case FormatGrokCLI:
		return NewGrokCLIProvider(c)
	default:
		return NewClaudeCodeProvider(c)
	}
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or subscription/quota-exhaustion signals. Generic 429/rate-limit
// text, authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"usage limit reached", "hit your limit", "5-hour limit", "weekly limit",
		"out of extra usage", "subscription limit",
		"余额不足", "额度不足", "额度已用尽", "欠费",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s — no CLI output captured (path resolution or process launch failed)", c.Provider(), c.Model)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s — attempt %d/%d\nresponse body: %s",
			c.Provider(), c.Model, i+1, len(attempts), clipBody(a.Body))
	}
}

func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion via the configured local CLI
// provider to verify the local authentication and selected model respond.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	// Disable retries for connection tests so failures surface promptly.
	c.Retry.ConnectAttempts = -1
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{"You are a connection test. Output only the two characters OK — no thinking, no explanation, nothing else."},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      1024,
		NonStreaming:   !c.Stream,
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("model returned no reply (%s CLI responded without text)", c.Provider())
	}
	return lat, reply, nil
}
