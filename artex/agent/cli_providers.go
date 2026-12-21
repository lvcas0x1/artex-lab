package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

const (
	// FormatGeminiCLI routes LLM invocations through the local Google Gemini CLI
	// (`gemini --output-format stream-json`).
	FormatGeminiCLI = "gemini-cli"

	// FormatCodexCLI routes LLM invocations through the local OpenAI Codex CLI
	// (`codex exec --json`) authenticated with the user's ChatGPT subscription.
	FormatCodexCLI = "codex-cli"

	// FormatGrokCLI routes LLM invocations through the local xAI Grok Build CLI
	// (`grok --output-format streaming-json`).
	FormatGrokCLI = "grok-cli"

	// DefaultGeminiModel is the default model when FormatGeminiCLI is selected.
	DefaultGeminiModel = "gemini-2.5-pro"

	// DefaultCodexModel is the default model when FormatCodexCLI is selected.
	DefaultCodexModel = "gpt-5.4"

	// DefaultGrokModel is the default model when FormatGrokCLI is selected.
	DefaultGrokModel = "grok-4.5"
)

// KnownGeminiModels lists standard Gemini CLI models surfaced in the UI picker.
var KnownGeminiModels = []string{
	"gemini-2.5-pro",
	"gemini-2.5-flash",
	"gemini-3-pro-preview",
	"gemini-3-flash-preview",
	"auto",
}

// KnownCodexModels lists standard Codex CLI models surfaced in the UI picker.
var KnownCodexModels = []string{
	"gpt-5.4",
	"gpt-5.3-codex",
	"gpt-5.2-codex",
	"o3",
	"o4-mini",
}

// KnownGrokModels lists standard Grok Build CLI models surfaced in the UI picker.
var KnownGrokModels = []string{
	"grok-4.5",
	"grok-4.20",
	"grok-4",
	"grok-code-fast-1",
	"auto",
}

// NormalizeFormat canonicalizes a provider format string to one of the
// supported local CLI formats, defaulting empty or unrecognized values to
// FormatClaudeCode.
func NormalizeFormat(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatGeminiCLI:
		return FormatGeminiCLI
	case FormatCodexCLI:
		return FormatCodexCLI
	case FormatGrokCLI:
		return FormatGrokCLI
	default:
		return FormatClaudeCode
	}
}

// DefaultModelForFormat returns the default model ID/alias for a CLI format.
func DefaultModelForFormat(format string) string {
	switch NormalizeFormat(format) {
	case FormatGeminiCLI:
		return DefaultGeminiModel
	case FormatCodexCLI:
		return DefaultCodexModel
	case FormatGrokCLI:
		return DefaultGrokModel
	default:
		return DefaultClaudeModel
	}
}

// KnownModelsForFormat returns the curated model list for a CLI format.
func KnownModelsForFormat(format string) []string {
	switch NormalizeFormat(format) {
	case FormatGeminiCLI:
		return KnownGeminiModels
	case FormatCodexCLI:
		return KnownCodexModels
	case FormatGrokCLI:
		return KnownGrokModels
	default:
		return KnownClaudeModels
	}
}

// buildCombinedCLIPrompt merges system instructions, the <artex_tool_call>
// protocol, and multi-turn conversation history into a single stdin prompt for
// CLI backends that do not accept a separate --system-prompt-file flag.
func buildCombinedCLIPrompt(system []string, tools []llm.ToolSchema, messages []llm.Message) string {
	systemPrompt := buildClaudeSystemPrompt(system, tools)
	userPrompt := buildClaudeUserPrompt(messages, len(tools) > 0)
	if systemPrompt == "" {
		return userPrompt
	}
	if userPrompt == "" {
		return systemPrompt
	}
	var b strings.Builder
	if len(tools) > 0 {
		b.WriteString("[ARTEX EXTERNAL RUNTIME PROTOCOL]\n")
		b.WriteString("You are acting strictly as a text-only LLM backend for an external Go host runtime (ARTEX).\n")
		b.WriteString("Do NOT call any native CLI/shell/editor tools and do NOT say a tool is missing from this CLI session.\n")
		b.WriteString("ARTEX executes all tools listed below by parsing `<artex_tool_call>{\"name\":\"...\",\"input\":{...}}</artex_tool_call>` blocks directly from your plain-text response.\n")
		b.WriteString("Whenever you need to invoke a listed tool, output the `<artex_tool_call>` block as plain text and stop your turn.\n")
		b.WriteString("[END PROTOCOL]\n\n")
	}
	b.WriteString("[SYSTEM INSTRUCTIONS]\n")
	b.WriteString(systemPrompt)
	b.WriteString("\n[END SYSTEM INSTRUCTIONS]\n\n")
	b.WriteString(userPrompt)
	return b.String()
}

// cleanCLIEnv builds a child process environment with optional blocked keys
// stripped and optional HTTP/HTTPS/ALL proxy variables applied.
func cleanCLIEnv(proxy string, blocked map[string]bool) []string {
	strip := make(map[string]bool, len(blocked)+6)
	for k, v := range blocked {
		if v {
			strip[k] = true
		}
	}
	if proxy != "" {
		strip["HTTP_PROXY"] = true
		strip["HTTPS_PROXY"] = true
		strip["ALL_PROXY"] = true
		strip["http_proxy"] = true
		strip["https_proxy"] = true
		strip["all_proxy"] = true
	}
	src := os.Environ()
	env := make([]string, 0, len(src)+6)
	for _, kv := range src {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strip[k] {
			continue
		}
		env = append(env, kv)
	}
	if proxy != "" {
		env = append(env,
			"HTTP_PROXY="+proxy,
			"HTTPS_PROXY="+proxy,
			"ALL_PROXY="+proxy,
			"http_proxy="+proxy,
			"https_proxy="+proxy,
			"all_proxy="+proxy,
		)
	}
	return env
}

func resolveConnectRetries(r RetryConfig) int {
	if r.ConnectAttempts == 0 {
		return 3
	}
	if r.ConnectAttempts < 0 {
		return 0
	}
	return r.ConnectAttempts
}

func resolveConnectRetryDelay(r RetryConfig, attempt int) time.Duration {
	if r.ConnectInterval > 0 {
		return r.ConnectInterval
	}
	d := 500 * time.Millisecond << attempt
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d
}

// ============================================================================
// Gemini CLI Provider (`gemini --output-format stream-json`)
// ============================================================================

// ResolveGeminiCLI locates the Gemini CLI binary via explicit path,
// ARTEX_GEMINI_BIN, PATH, and standard macOS/Linux installation paths.
func ResolveGeminiCLI(explicit string) (string, error) {
	resolved, err := resolveCLIBinary(explicit, "ARTEX_GEMINI_BIN", "gemini")
	if err != nil {
		if strings.TrimSpace(explicit) != "" {
			return "", fmt.Errorf("Gemini CLI (%q) not found: verify the path or install @google/gemini-cli", explicit)
		}
		return "", fmt.Errorf("Gemini CLI (gemini) not found: install @google/gemini-cli and sign in with `gemini`")
	}
	return resolved, nil
}

// CheckGeminiAuth inspects the local Gemini CLI binary, version, and
// authentication state (~/.gemini/oauth_creds.json, ~/.gemini/google_accounts.json,
// or GEMINI_API_KEY).
func CheckGeminiAuth(ctx context.Context, cliPath string) CLIAuthStatus {
	resolved, err := ResolveGeminiCLI(cliPath)
	if err != nil {
		return CLIAuthStatus{Format: FormatGeminiCLI, Available: false, Error: err.Error()}
	}
	status := CLIAuthStatus{
		Format:    FormatGeminiCLI,
		Available: true,
		CLIPath:   resolved,
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	vcmd := exec.CommandContext(cctx, resolved, "--version")
	vcmd.Env = cleanCLIEnv("", nil)
	if out, verr := vcmd.Output(); verr == nil {
		status.Version = strings.TrimSpace(string(out))
	}

	home, _ := os.UserHomeDir()
	if home != "" {
		geminiDir := filepath.Join(home, ".gemini")
		// Read account email from ~/.gemini/google_accounts.json if present.
		if raw, rerr := os.ReadFile(filepath.Join(geminiDir, "google_accounts.json")); rerr == nil && len(bytes.TrimSpace(raw)) > 0 {
			var acct struct {
				Active string `json:"active"`
				Email  string `json:"email"`
			}
			if json.Unmarshal(raw, &acct) == nil {
				if acct.Active != "" {
					status.Email = acct.Active
				} else if acct.Email != "" {
					status.Email = acct.Email
				}
			}
		}

		// Read OAuth credentials from ~/.gemini/oauth_creds.json if present.
		if raw, rerr := os.ReadFile(filepath.Join(geminiDir, "oauth_creds.json")); rerr == nil && len(bytes.TrimSpace(raw)) > 0 {
			var creds struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				IDToken      string `json:"id_token"`
				Email        string `json:"email"`
				ExpiryDate   int64  `json:"expiry_date"`
			}
			if json.Unmarshal(raw, &creds) == nil && (creds.AccessToken != "" || creds.RefreshToken != "" || creds.IDToken != "") {
				status.LoggedIn = true
				status.AuthMethod = "google_oauth"
				status.SubscriptionType = "Google Account"
				if status.Email == "" && creds.Email != "" {
					status.Email = creds.Email
				}
				if creds.ExpiryDate > 0 {
					status.ExpiresAt = time.UnixMilli(creds.ExpiryDate).UTC().Format(time.RFC3339)
				}
				return status
			}
		}

		if status.Email != "" {
			status.LoggedIn = true
			status.AuthMethod = "google_oauth"
			status.SubscriptionType = "Google Account"
			return status
		}
	}

	if strings.TrimSpace(os.Getenv("GEMINI_API_KEY")) != "" {
		status.LoggedIn = true
		status.AuthMethod = "api_key"
		return status
	}

	status.LoggedIn = false
	status.Error = "Gemini CLI is not signed in. Run `gemini` in your terminal to sign in with Google, or set GEMINI_API_KEY."
	return status
}

// GeminiCLIProvider implements norma's llm.Provider by invoking the local
// Gemini CLI (`gemini --output-format stream-json`).
type GeminiCLIProvider struct {
	cliPath string
	model   string
	proxy   string
	retry   RetryConfig
	limiter *cliRateLimiter
}

// NewGeminiCLIProvider validates cfg and builds a GeminiCLIProvider.
func NewGeminiCLIProvider(cfg Config) (*GeminiCLIProvider, error) {
	cliPath, err := ResolveGeminiCLI(cfg.CLIPath)
	if err != nil {
		return nil, err
	}
	proxy := strings.TrimSpace(cfg.Proxy)
	if proxy != "" {
		if err := validateProxyURL(proxy); err != nil {
			return nil, err
		}
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultGeminiModel
	}
	var lim *cliRateLimiter
	if cfg.RatePerSecond > 0 || cfg.RatePerMinute > 0 {
		lim = newCLIRateLimiter(cfg.RatePerSecond, cfg.RatePerMinute)
	}
	return &GeminiCLIProvider{
		cliPath: cliPath,
		model:   model,
		proxy:   proxy,
		retry:   cfg.Retry,
		limiter: lim,
	}, nil
}

// Stream implements llm.Provider by streaming `gemini --output-format stream-json`.
func (p *GeminiCLIProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.limiter != nil {
			if err := p.limiter.Wait(ctx); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
		maxRetries := resolveConnectRetries(p.retry)
		for attempt := 0; ; attempt++ {
			emitted := false
			var attemptErr error
			stopCaller := false
			for ev, err := range p.streamOnce(ctx, req) {
				if err != nil {
					attemptErr = err
					break
				}
				emitted = true
				if !yield(ev, nil) {
					stopCaller = true
					break
				}
			}
			if stopCaller {
				return
			}
			if attemptErr == nil {
				return
			}
			if emitted || attempt >= maxRetries || !isRetryableClaudeError(ctx, attemptErr) {
				yield(llm.StreamEvent{}, attemptErr)
				return
			}
			if err := waitRetryDelay(ctx, resolveConnectRetryDelay(p.retry, attempt)); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
	}
}

// Complete implements llm.Provider for non-streaming callers by folding Stream.
func (p *GeminiCLIProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

type geminiStreamEnvelope struct {
	Type     string `json:"type"`
	Role     string `json:"role,omitempty"`
	Content  string `json:"content,omitempty"`
	Delta    bool   `json:"delta,omitempty"`
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
	Message  string `json:"message,omitempty"`
	Error    *struct {
		Type    string `json:"type,omitempty"`
		Message string `json:"message,omitempty"`
		Code    int    `json:"code,omitempty"`
	} `json:"error,omitempty"`
	Stats *struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
		Cached       int `json:"cached"`
		Input        int `json:"input"`
		Output       int `json:"output"`
		TotalTokens  int `json:"total_tokens"`
	} `json:"stats,omitempty"`
}

func (p *GeminiCLIProvider) streamOnce(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		combinedPrompt := buildCombinedCLIPrompt(req.System, req.Tools, req.Messages)

		args := []string{"--output-format", "stream-json"}
		if p.model != "" && !strings.EqualFold(p.model, "auto") {
			args = append(args, "-m", p.model)
		}

		capt := llmrec.CaptureFrom(ctx)
		if capt != nil {
			reqSnap, _ := json.Marshal(map[string]any{
				"provider":    FormatGeminiCLI,
				"cli":         p.cliPath,
				"model":       p.model,
				"tools_count": len(req.Tools),
				"prompt":      combinedPrompt,
			})
			capt.SetRequest(string(reqSnap))
		}

		cmd := exec.CommandContext(ctx, p.cliPath, args...)
		cmd.Env = cleanCLIEnv(p.proxy, nil)
		cmd.Stdin = strings.NewReader(combinedPrompt)

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("gemini-cli: stdout pipe: %w", err))
			return
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("gemini-cli: start %s: %w", p.cliPath, err))
			return
		}

		var reader io.ReadCloser = stdoutPipe
		if capt != nil {
			reader = capt.TeeResponse(200, stdoutPipe)
		}

		hasTools := len(req.Tools) > 0
		var parser *toolCallStreamParser
		if hasTools {
			parser = newToolCallStreamParser()
		}

		var (
			sawMessageStart bool
			lastUsage       llm.Usage
			resultErr       error
			stoppedByCaller bool
		)

		emit := func(ev llm.StreamEvent) bool {
			if !yield(ev, nil) {
				stoppedByCaller = true
				return false
			}
			return true
		}
		ensureStart := func() bool {
			if sawMessageStart {
				return true
			}
			sawMessageStart = true
			return emit(llm.StreamEvent{Type: llm.SEMessageStart})
		}

		br := bufio.NewReaderSize(reader, 64*1024)
		for {
			lineBytes, readErr := br.ReadBytes('\n')
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if line != "" && line[0] == '{' {
					var env geminiStreamEnvelope
					if jerr := json.Unmarshal([]byte(line), &env); jerr == nil {
						switch env.Type {
						case "init":
							ensureStart()
						case "message":
							role := strings.ToLower(strings.TrimSpace(env.Role))
							if (role == "assistant" || role == "model") && env.Content != "" {
								if !ensureStart() {
									break
								}
								if hasTools {
									for _, pe := range parser.Feed(env.Content) {
										if !emit(pe) {
											break
										}
									}
								} else {
									emit(llm.StreamEvent{Type: llm.SETextDelta, Text: env.Content})
								}
							}
						case "error":
							if strings.EqualFold(env.Severity, "warning") {
								break
							}
							msg := strings.TrimSpace(env.Message)
							code := 0
							if env.Error != nil {
								if env.Error.Message != "" {
									msg = strings.TrimSpace(env.Error.Message)
								}
								code = env.Error.Code
							}
							if msg == "" {
								msg = "gemini CLI returned an error event"
							}
							resultErr = formatCLIError(FormatGeminiCLI, code, msg)
						case "result":
							if env.Stats != nil {
								inTok := env.Stats.InputTokens
								if inTok == 0 && env.Stats.Input > 0 {
									inTok = env.Stats.Input
								}
								outTok := env.Stats.OutputTokens
								if outTok == 0 && env.Stats.Output > 0 {
									outTok = env.Stats.Output
								}
								lastUsage.InputTokens = inTok
								lastUsage.OutputTokens = outTok
								lastUsage.CacheReadTokens = env.Stats.Cached
							}
							if strings.EqualFold(env.Status, "error") || env.Error != nil {
								msg := strings.TrimSpace(env.Message)
								code := 0
								if env.Error != nil {
									if env.Error.Message != "" {
										msg = strings.TrimSpace(env.Error.Message)
									}
									code = env.Error.Code
								}
								if msg == "" {
									msg = "gemini CLI returned an error result"
								}
								resultErr = formatCLIError(FormatGeminiCLI, code, msg)
							}
						}
					}
				}
			}
			if stoppedByCaller {
				break
			}
			if readErr != nil {
				if readErr != io.EOF {
					resultErr = fmt.Errorf("gemini-cli: read stdout: %w", readErr)
				}
				break
			}
		}

		_ = reader.Close()
		waitErr := cmd.Wait()

		if stoppedByCaller {
			return
		}
		if ctx.Err() != nil {
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		if resultErr != nil {
			yield(llm.StreamEvent{}, resultErr)
			return
		}
		if waitErr != nil {
			stderrText := strings.TrimSpace(stderrBuf.String())
			if stderrText != "" {
				yield(llm.StreamEvent{}, formatCLIError(FormatGeminiCLI, 0, stderrText))
			} else {
				yield(llm.StreamEvent{}, fmt.Errorf("gemini-cli: process failed: %w", waitErr))
			}
			return
		}

		if !ensureStart() {
			return
		}
		if hasTools {
			for _, pe := range parser.Flush() {
				if !emit(pe) {
					return
				}
			}
		}
		stopReason := "end_turn"
		if hasTools && parser.ToolCallCount() > 0 {
			stopReason = "tool_use"
		}
		if !emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stopReason, Usage: lastUsage}) {
			return
		}
		emit(llm.StreamEvent{Type: llm.SEMessageStop})
	}
}

// ============================================================================
// Codex CLI Provider (`codex exec --json`)
// ============================================================================

// ResolveCodexCLI locates the Codex CLI binary via explicit path,
// ARTEX_CODEX_BIN, PATH, and standard macOS/Linux installation paths.
func ResolveCodexCLI(explicit string) (string, error) {
	resolved, err := resolveCLIBinary(explicit, "ARTEX_CODEX_BIN", "codex")
	if err != nil {
		if strings.TrimSpace(explicit) != "" {
			return "", fmt.Errorf("Codex CLI (%q) not found: verify the path or install @openai/codex", explicit)
		}
		return "", fmt.Errorf("Codex CLI (codex) not found: install @openai/codex and run `codex login`")
	}
	return resolved, nil
}

func cleanCodexEnv(proxy string) []string {
	return cleanCLIEnv(proxy, map[string]bool{
		"OPENAI_API_KEY": true,
		"CODEX_API_KEY":  true,
	})
}

// CheckCodexAuth inspects the local Codex CLI binary, version, and ChatGPT
// subscription login status via `codex login status`.
func CheckCodexAuth(ctx context.Context, cliPath string) CLIAuthStatus {
	resolved, err := ResolveCodexCLI(cliPath)
	if err != nil {
		return CLIAuthStatus{Format: FormatCodexCLI, Available: false, Error: err.Error()}
	}
	status := CLIAuthStatus{
		Format:    FormatCodexCLI,
		Available: true,
		CLIPath:   resolved,
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	vcmd := exec.CommandContext(cctx, resolved, "--version")
	vcmd.Env = cleanCodexEnv("")
	if out, verr := vcmd.Output(); verr == nil {
		status.Version = strings.TrimSpace(string(out))
	}

	acmd := exec.CommandContext(cctx, resolved, "login", "status")
	acmd.Env = cleanCodexEnv("")
	out, aerr := acmd.CombinedOutput()
	raw := strings.TrimSpace(string(out))
	lower := strings.ToLower(raw)

	if strings.Contains(lower, "logged in") && !strings.Contains(lower, "not logged in") {
		status.LoggedIn = true
		switch {
		case strings.Contains(lower, "chatgpt"):
			status.AuthMethod = "chatgpt"
			status.SubscriptionType = "ChatGPT"
		case strings.Contains(lower, "api key"):
			status.AuthMethod = "api_key"
		default:
			status.AuthMethod = "codex"
		}
		return status
	}

	status.LoggedIn = false
	if strings.Contains(lower, "not logged in") {
		status.Error = "Codex CLI is not logged in. Run `codex login` in your terminal to sign in with ChatGPT."
	} else if aerr != nil {
		status.Error = fmt.Sprintf("Failed to check Codex CLI login status: %v (%s)", aerr, clipBody(raw))
	} else {
		status.Error = fmt.Sprintf("Codex CLI is not logged in (%s). Run `codex login` in your terminal.", clipBody(raw))
	}
	return status
}

// CodexCLIProvider implements norma's llm.Provider by invoking the local
// OpenAI Codex CLI (`codex exec --json`) authenticated via ChatGPT subscription.
type CodexCLIProvider struct {
	cliPath         string
	model           string
	proxy           string
	thinkingType    string
	reasoningEffort string
	retry           RetryConfig
	limiter         *cliRateLimiter
}

// NewCodexCLIProvider validates cfg and builds a CodexCLIProvider.
func NewCodexCLIProvider(cfg Config) (*CodexCLIProvider, error) {
	cliPath, err := ResolveCodexCLI(cfg.CLIPath)
	if err != nil {
		return nil, err
	}
	proxy := strings.TrimSpace(cfg.Proxy)
	if proxy != "" {
		if err := validateProxyURL(proxy); err != nil {
			return nil, err
		}
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultCodexModel
	}
	var lim *cliRateLimiter
	if cfg.RatePerSecond > 0 || cfg.RatePerMinute > 0 {
		lim = newCLIRateLimiter(cfg.RatePerSecond, cfg.RatePerMinute)
	}
	return &CodexCLIProvider{
		cliPath:         cliPath,
		model:           model,
		proxy:           proxy,
		thinkingType:    strings.TrimSpace(cfg.ThinkingType),
		reasoningEffort: strings.TrimSpace(cfg.ReasoningEffort),
		retry:           cfg.Retry,
		limiter:         lim,
	}, nil
}

func (p *CodexCLIProvider) effectiveEffort(req llm.CompletionRequest) string {
	if req.Thinking == "disabled" || (req.Thinking != "enabled" && p.thinkingType == "disabled") {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(p.reasoningEffort)) {
	case "low", "medium", "high", "xhigh":
		return strings.ToLower(strings.TrimSpace(p.reasoningEffort))
	case "max":
		return "xhigh"
	default:
		return ""
	}
}

// Stream implements llm.Provider by streaming `codex exec --json`.
func (p *CodexCLIProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.limiter != nil {
			if err := p.limiter.Wait(ctx); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
		maxRetries := resolveConnectRetries(p.retry)
		for attempt := 0; ; attempt++ {
			emitted := false
			var attemptErr error
			stopCaller := false
			for ev, err := range p.streamOnce(ctx, req) {
				if err != nil {
					attemptErr = err
					break
				}
				emitted = true
				if !yield(ev, nil) {
					stopCaller = true
					break
				}
			}
			if stopCaller {
				return
			}
			if attemptErr == nil {
				return
			}
			if emitted || attempt >= maxRetries || !isRetryableClaudeError(ctx, attemptErr) {
				yield(llm.StreamEvent{}, attemptErr)
				return
			}
			if err := waitRetryDelay(ctx, resolveConnectRetryDelay(p.retry, attempt)); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
	}
}

// Complete implements llm.Provider for non-streaming callers by folding Stream.
func (p *CodexCLIProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

type codexStreamEnvelope struct {
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`
	Error   *struct {
		Message string `json:"message,omitempty"`
	} `json:"error,omitempty"`
	Item *struct {
		ID       string `json:"id,omitempty"`
		Type     string `json:"type,omitempty"`
		Text     string `json:"text,omitempty"`
		Message  string `json:"message,omitempty"`
		Severity string `json:"severity,omitempty"`
	} `json:"item,omitempty"`
	Usage *struct {
		InputTokens           int `json:"input_tokens"`
		CachedInputTokens     int `json:"cached_input_tokens"`
		CacheWriteInputTokens int `json:"cache_write_input_tokens"`
		OutputTokens          int `json:"output_tokens"`
		ReasoningOutputTokens int `json:"reasoning_output_tokens"`
	} `json:"usage,omitempty"`
}

const codexExternalRuntimeProtocol = "You are acting strictly as a text-only LLM backend for an external Go host runtime (ARTEX). NEVER invoke any native Codex tools (no shell, exec, file, subagent, or web tools) and never claim a listed tool is unavailable in this session. ARTEX executes all host tools by parsing `<artex_tool_call>{\"name\":\"...\",\"input\":{...}}</artex_tool_call>` blocks from your plain-text response. Whenever you need to call a listed host tool, output the `<artex_tool_call>` block as plain text and stop your turn immediately."

// tomlBasicString encodes s as a TOML basic string literal ("..."), suitable
// for passing via `codex exec -c key=<value>`.
func tomlBasicString(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(buf.String(), "\n")
}

func (p *CodexCLIProvider) streamOnce(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		systemPrompt := buildClaudeSystemPrompt(req.System, req.Tools)
		userPrompt := buildClaudeUserPrompt(req.Messages, len(req.Tools) > 0)

		var devInstructions string
		var stdinPrompt string
		if len(req.Tools) > 0 {
			if systemPrompt != "" {
				devInstructions = codexExternalRuntimeProtocol + "\n\n" + systemPrompt
			} else {
				devInstructions = codexExternalRuntimeProtocol
			}
		} else {
			devInstructions = systemPrompt
		}

		// Stay well below Linux's 128 KiB MAX_ARG_STRLEN for a single argv entry.
		const maxCodexArgBytes = 64 * 1024
		if len(devInstructions) <= maxCodexArgBytes {
			stdinPrompt = userPrompt
			if stdinPrompt == "" {
				stdinPrompt = "Proceed."
			}
		} else {
			if len(req.Tools) > 0 {
				devInstructions = codexExternalRuntimeProtocol
			} else {
				devInstructions = ""
			}
			stdinPrompt = buildCombinedCLIPrompt(req.System, req.Tools, req.Messages)
		}

		args := []string{
			"exec",
			"--json",
			"--skip-git-repo-check",
			"--ephemeral",
			"--ignore-user-config",
			"--no-subagents",
			"--disable", "shell_tool",
			"--disable", "unified_exec",
			"--disable", "apps",
			"--disable", "browser_use",
			"--disable", "computer_use",
			"--disable", "code_mode_host",
			"--sandbox", "read-only",
			"--color", "never",
			"-c", `approval_policy="never"`,
		}
		if devInstructions != "" {
			args = append(args, "-c", "developer_instructions="+tomlBasicString(devInstructions))
		}
		if p.model != "" && !strings.EqualFold(p.model, "auto") && !strings.EqualFold(p.model, "default") {
			args = append(args, "-m", p.model)
		}
		if effort := p.effectiveEffort(req); effort != "" {
			args = append(args, "-c", "model_reasoning_effort="+effort)
		}
		args = append(args, "-")

		if len(req.Tools) > 0 && stdinPrompt != "" && !strings.Contains(stdinPrompt, "<artex_tool_call>") {
			stdinPrompt += "\n\n[ARTEX Runtime: Native Codex tools are disabled in this session. To invoke any host tool listed in developer_instructions, emit <artex_tool_call>{\"name\":\"...\",\"input\":{...}}</artex_tool_call> as plain text and stop.]"
		}

		capt := llmrec.CaptureFrom(ctx)
		if capt != nil {
			reqSnap, _ := json.Marshal(map[string]any{
				"provider":               FormatCodexCLI,
				"cli":                    p.cliPath,
				"model":                  p.model,
				"effort":                 p.effectiveEffort(req),
				"tools_count":            len(req.Tools),
				"developer_instructions": devInstructions,
				"prompt":                 stdinPrompt,
			})
			capt.SetRequest(string(reqSnap))
		}

		cmd := exec.CommandContext(ctx, p.cliPath, args...)
		cmd.Env = cleanCodexEnv(p.proxy)
		cmd.Stdin = strings.NewReader(stdinPrompt)

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("codex-cli: stdout pipe: %w", err))
			return
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("codex-cli: start %s: %w", p.cliPath, err))
			return
		}

		var reader io.ReadCloser = stdoutPipe
		if capt != nil {
			reader = capt.TeeResponse(200, stdoutPipe)
		}

		hasTools := len(req.Tools) > 0
		var parser *toolCallStreamParser
		if hasTools {
			parser = newToolCallStreamParser()
		}

		var (
			sawMessageStart bool
			lastUsage       llm.Usage
			resultErr       error
			stoppedByCaller bool
		)

		emit := func(ev llm.StreamEvent) bool {
			if !yield(ev, nil) {
				stoppedByCaller = true
				return false
			}
			return true
		}
		ensureStart := func() bool {
			if sawMessageStart {
				return true
			}
			sawMessageStart = true
			return emit(llm.StreamEvent{Type: llm.SEMessageStart})
		}

		br := bufio.NewReaderSize(reader, 64*1024)
		for {
			lineBytes, readErr := br.ReadBytes('\n')
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if line != "" && line[0] == '{' {
					var env codexStreamEnvelope
					if jerr := json.Unmarshal([]byte(line), &env); jerr == nil {
						switch env.Type {
						case "thread.started", "turn.started":
							ensureStart()
						case "item.completed":
							if env.Item == nil {
								break
							}
							switch env.Item.Type {
							case "agent_message":
								if env.Item.Text == "" {
									break
								}
								if !ensureStart() {
									break
								}
								if hasTools {
									for _, pe := range parser.Feed(env.Item.Text) {
										if !emit(pe) {
											break
										}
									}
								} else {
									emit(llm.StreamEvent{Type: llm.SETextDelta, Text: env.Item.Text})
								}
							case "reasoning":
								if env.Item.Text != "" {
									if !ensureStart() {
										break
									}
									emit(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: env.Item.Text})
								}
							}
						case "turn.completed":
							if env.Usage != nil {
								lastUsage.InputTokens = env.Usage.InputTokens
								lastUsage.CacheReadTokens = env.Usage.CachedInputTokens
								lastUsage.CacheWriteTokens = env.Usage.CacheWriteInputTokens
								outTok := env.Usage.OutputTokens
								if outTok == 0 && env.Usage.ReasoningOutputTokens > 0 {
									outTok = env.Usage.ReasoningOutputTokens
								}
								lastUsage.OutputTokens = outTok
							}
						case "error":
							msg := strings.TrimSpace(env.Message)
							if msg == "" && env.Error != nil {
								msg = strings.TrimSpace(env.Error.Message)
							}
							if msg == "" {
								msg = "codex CLI returned an error event"
							}
							resultErr = formatCLIError(FormatCodexCLI, 0, msg)
						case "turn.failed":
							msg := ""
							if env.Error != nil {
								msg = strings.TrimSpace(env.Error.Message)
							}
							if msg == "" {
								msg = strings.TrimSpace(env.Message)
							}
							if msg == "" {
								msg = "codex CLI turn failed"
							}
							resultErr = formatCLIError(FormatCodexCLI, 0, msg)
						}
					}
				}
			}
			if stoppedByCaller {
				break
			}
			if readErr != nil {
				if readErr != io.EOF {
					resultErr = fmt.Errorf("codex-cli: read stdout: %w", readErr)
				}
				break
			}
		}

		_ = reader.Close()
		waitErr := cmd.Wait()

		if stoppedByCaller {
			return
		}
		if ctx.Err() != nil {
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		if resultErr != nil {
			yield(llm.StreamEvent{}, resultErr)
			return
		}
		if waitErr != nil {
			stderrText := strings.TrimSpace(stderrBuf.String())
			if stderrText != "" {
				yield(llm.StreamEvent{}, formatCLIError(FormatCodexCLI, 0, stderrText))
			} else {
				yield(llm.StreamEvent{}, fmt.Errorf("codex-cli: process failed: %w", waitErr))
			}
			return
		}

		if !ensureStart() {
			return
		}
		if hasTools {
			for _, pe := range parser.Flush() {
				if !emit(pe) {
					return
				}
			}
		}
		stopReason := "end_turn"
		if hasTools && parser.ToolCallCount() > 0 {
			stopReason = "tool_use"
		}
		if !emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stopReason, Usage: lastUsage}) {
			return
		}
		emit(llm.StreamEvent{Type: llm.SEMessageStop})
	}
}

// ============================================================================
// Grok Build CLI Provider (`grok --prompt-file <path> --output-format streaming-json`)
// ============================================================================

// ResolveGrokCLI locates the Grok Build CLI binary via explicit path,
// ARTEX_GROK_BIN, PATH, and standard macOS/Linux installation paths.
func ResolveGrokCLI(explicit string) (string, error) {
	resolved, err := resolveCLIBinary(explicit, "ARTEX_GROK_BIN", "grok")
	if err != nil {
		if strings.TrimSpace(explicit) != "" {
			return "", fmt.Errorf("Grok Build CLI (%q) not found: verify the path or install Grok Build CLI", explicit)
		}
		return "", fmt.Errorf("Grok Build CLI (grok) not found: install Grok Build CLI and run `grok login`")
	}
	return resolved, nil
}

// CheckGrokAuth inspects the local Grok Build CLI binary, version, and
// authentication state (~/.grok/auth.json from `grok login` or XAI_API_KEY).
func CheckGrokAuth(ctx context.Context, cliPath string) CLIAuthStatus {
	resolved, err := ResolveGrokCLI(cliPath)
	if err != nil {
		return CLIAuthStatus{Format: FormatGrokCLI, Available: false, Error: err.Error()}
	}
	status := CLIAuthStatus{
		Format:    FormatGrokCLI,
		Available: true,
		CLIPath:   resolved,
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	vcmd := exec.CommandContext(cctx, resolved, "--version")
	vcmd.Env = cleanCLIEnv("", nil)
	if out, verr := vcmd.Output(); verr == nil {
		status.Version = strings.TrimSpace(string(out))
	}

	home, _ := os.UserHomeDir()
	if home != "" {
		authPath := filepath.Join(home, ".grok", "auth.json")
		if raw, rerr := os.ReadFile(authPath); rerr == nil && len(bytes.TrimSpace(raw)) > 0 {
			var auth struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				IDToken      string `json:"id_token"`
				Token        string `json:"token"`
				APIKey       string `json:"api_key"`
				Email        string `json:"email"`
				Username     string `json:"username"`
				Plan         string `json:"plan"`
				Tier         string `json:"tier"`
				ExpiresAt    string `json:"expires_at"`
				ExpiryDate   int64  `json:"expiry_date"`
			}
			if json.Unmarshal(raw, &auth) == nil &&
				(auth.AccessToken != "" || auth.RefreshToken != "" || auth.IDToken != "" || auth.Token != "" || auth.APIKey != "") {
				status.LoggedIn = true
				if auth.APIKey != "" && auth.AccessToken == "" && auth.RefreshToken == "" && auth.Token == "" {
					status.AuthMethod = "api_key"
				} else {
					status.AuthMethod = "xai_oauth"
					status.SubscriptionType = "SuperGrok / xAI"
				}
				if auth.Plan != "" {
					status.PlanTier = auth.Plan
				} else if auth.Tier != "" {
					status.PlanTier = auth.Tier
				}
				if auth.Email != "" {
					status.Email = auth.Email
				} else if auth.Username != "" {
					status.Email = auth.Username
				}
				if auth.ExpiresAt != "" {
					status.ExpiresAt = auth.ExpiresAt
				} else if auth.ExpiryDate > 0 {
					status.ExpiresAt = time.UnixMilli(auth.ExpiryDate).UTC().Format(time.RFC3339)
				}
				return status
			}
		}
	}

	if strings.TrimSpace(os.Getenv("XAI_API_KEY")) != "" || strings.TrimSpace(os.Getenv("GROK_CODE_XAI_API_KEY")) != "" {
		status.LoggedIn = true
		status.AuthMethod = "api_key"
		return status
	}

	status.LoggedIn = false
	status.Error = "Grok Build CLI is not signed in. Run `grok login` (or `grok login --device-auth`) in your terminal, or set XAI_API_KEY."
	return status
}

// GrokCLIProvider implements norma's llm.Provider by invoking the local xAI
// Grok Build CLI (`grok --prompt-file <path> --output-format streaming-json`).
type GrokCLIProvider struct {
	cliPath         string
	model           string
	proxy           string
	thinkingType    string
	reasoningEffort string
	retry           RetryConfig
	limiter         *cliRateLimiter
}

// NewGrokCLIProvider validates cfg and builds a GrokCLIProvider.
func NewGrokCLIProvider(cfg Config) (*GrokCLIProvider, error) {
	cliPath, err := ResolveGrokCLI(cfg.CLIPath)
	if err != nil {
		return nil, err
	}
	proxy := strings.TrimSpace(cfg.Proxy)
	if proxy != "" {
		if err := validateProxyURL(proxy); err != nil {
			return nil, err
		}
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultGrokModel
	}
	var lim *cliRateLimiter
	if cfg.RatePerSecond > 0 || cfg.RatePerMinute > 0 {
		lim = newCLIRateLimiter(cfg.RatePerSecond, cfg.RatePerMinute)
	}
	return &GrokCLIProvider{
		cliPath:         cliPath,
		model:           model,
		proxy:           proxy,
		thinkingType:    strings.TrimSpace(cfg.ThinkingType),
		reasoningEffort: strings.TrimSpace(cfg.ReasoningEffort),
		retry:           cfg.Retry,
		limiter:         lim,
	}, nil
}

func (p *GrokCLIProvider) effectiveEffort(req llm.CompletionRequest) string {
	if req.Thinking == "disabled" || (req.Thinking != "enabled" && p.thinkingType == "disabled") {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(p.reasoningEffort)) {
	case "low", "medium", "high":
		return strings.ToLower(strings.TrimSpace(p.reasoningEffort))
	case "xhigh", "max":
		return "high"
	default:
		return ""
	}
}

// Stream implements llm.Provider by streaming `grok --output-format streaming-json`.
func (p *GrokCLIProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.limiter != nil {
			if err := p.limiter.Wait(ctx); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
		maxRetries := resolveConnectRetries(p.retry)
		for attempt := 0; ; attempt++ {
			emitted := false
			var attemptErr error
			stopCaller := false
			for ev, err := range p.streamOnce(ctx, req) {
				if err != nil {
					attemptErr = err
					break
				}
				emitted = true
				if !yield(ev, nil) {
					stopCaller = true
					break
				}
			}
			if stopCaller {
				return
			}
			if attemptErr == nil {
				return
			}
			if emitted || attempt >= maxRetries || !isRetryableClaudeError(ctx, attemptErr) {
				yield(llm.StreamEvent{}, attemptErr)
				return
			}
			if err := waitRetryDelay(ctx, resolveConnectRetryDelay(p.retry, attempt)); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
	}
}

// Complete implements llm.Provider for non-streaming callers by folding Stream.
func (p *GrokCLIProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

type grokStreamEnvelope struct {
	Type    string `json:"type"`
	Role    string `json:"role,omitempty"`
	Delta   any    `json:"delta,omitempty"`
	Content any    `json:"content,omitempty"`
	Text    string `json:"text,omitempty"`
	Result  string `json:"result,omitempty"`
	IsError bool   `json:"is_error,omitempty"`
	Status  string `json:"status,omitempty"`
	Message *struct {
		Role    string `json:"role,omitempty"`
		Content []struct {
			Type     string `json:"type"`
			Text     string `json:"text,omitempty"`
			Thinking string `json:"thinking,omitempty"`
		} `json:"content,omitempty"`
	} `json:"message,omitempty"`
	Event *struct {
		Type  string `json:"type"`
		Delta *struct {
			Type     string `json:"type"`
			Text     string `json:"text,omitempty"`
			Thinking string `json:"thinking,omitempty"`
		} `json:"delta,omitempty"`
	} `json:"event,omitempty"`
	Error *struct {
		Message string `json:"message,omitempty"`
	} `json:"error,omitempty"`
	Usage *struct {
		InputTokens              int `json:"input_tokens"`
		PromptTokens             int `json:"prompt_tokens"`
		OutputTokens             int `json:"output_tokens"`
		CompletionTokens         int `json:"completion_tokens"`
		CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		CachedTokens             int `json:"cached_tokens"`
		CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
	} `json:"usage,omitempty"`
}

func (p *GrokCLIProvider) streamOnce(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		systemPrompt := buildClaudeSystemPrompt(req.System, req.Tools)
		userPrompt := buildClaudeUserPrompt(req.Messages, len(req.Tools) > 0)

		const maxGrokSysArgBytes = 64 * 1024
		var sysArg string
		var promptBody string
		if systemPrompt != "" && len(systemPrompt) <= maxGrokSysArgBytes {
			sysArg = systemPrompt
			promptBody = userPrompt
			if promptBody == "" {
				promptBody = "Proceed."
			}
		} else {
			promptBody = buildCombinedCLIPrompt(req.System, req.Tools, req.Messages)
		}

		// Grok Build CLI uses --prompt-file for headless prompts of arbitrary size
		// (unlike stdin piping, which `-p` does not consume).
		tmpFile, err := os.CreateTemp("", "artex-grok-prompt-*.txt")
		if err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("grok-cli: create prompt file: %w", err))
			return
		}
		promptPath := tmpFile.Name()
		defer os.Remove(promptPath)
		if _, err := tmpFile.WriteString(promptBody); err != nil {
			_ = tmpFile.Close()
			yield(llm.StreamEvent{}, fmt.Errorf("grok-cli: write prompt file: %w", err))
			return
		}
		if err := tmpFile.Close(); err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("grok-cli: close prompt file: %w", err))
			return
		}

		args := []string{
			"--prompt-file", promptPath,
			"--output-format", "streaming-json",
			"--no-auto-update",
			"--max-turns", "1",
			"--tools", "",
		}
		if sysArg != "" {
			args = append(args, "--system-prompt", sysArg)
		}
		if p.model != "" && !strings.EqualFold(p.model, "auto") && !strings.EqualFold(p.model, "default") {
			args = append(args, "--model", p.model)
		}
		if effort := p.effectiveEffort(req); effort != "" {
			args = append(args, "--effort", effort)
		}

		capt := llmrec.CaptureFrom(ctx)
		if capt != nil {
			reqSnap, _ := json.Marshal(map[string]any{
				"provider":      FormatGrokCLI,
				"cli":           p.cliPath,
				"model":         p.model,
				"effort":        p.effectiveEffort(req),
				"tools_count":   len(req.Tools),
				"system_prompt": sysArg,
				"prompt":        promptBody,
			})
			capt.SetRequest(string(reqSnap))
		}

		cmd := exec.CommandContext(ctx, p.cliPath, args...)
		cmd.Env = cleanCLIEnv(p.proxy, nil)

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("grok-cli: stdout pipe: %w", err))
			return
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("grok-cli: start %s: %w", p.cliPath, err))
			return
		}

		var reader io.ReadCloser = stdoutPipe
		if capt != nil {
			reader = capt.TeeResponse(200, stdoutPipe)
		}

		hasTools := len(req.Tools) > 0
		var parser *toolCallStreamParser
		if hasTools {
			parser = newToolCallStreamParser()
		}

		var (
			sawMessageStart bool
			sawTextDelta    bool
			lastUsage       llm.Usage
			resultErr       error
			stoppedByCaller bool
		)

		emit := func(ev llm.StreamEvent) bool {
			if !yield(ev, nil) {
				stoppedByCaller = true
				return false
			}
			return true
		}
		ensureStart := func() bool {
			if sawMessageStart {
				return true
			}
			sawMessageStart = true
			return emit(llm.StreamEvent{Type: llm.SEMessageStart})
		}
		emitText := func(txt string) bool {
			if txt == "" {
				return true
			}
			if !ensureStart() {
				return false
			}
			sawTextDelta = true
			if hasTools {
				for _, pe := range parser.Feed(txt) {
					if !emit(pe) {
						return false
					}
				}
				return true
			}
			return emit(llm.StreamEvent{Type: llm.SETextDelta, Text: txt})
		}
		emitThinking := func(txt string) bool {
			if txt == "" {
				return true
			}
			if !ensureStart() {
				return false
			}
			return emit(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: txt})
		}
		captureUsage := func(u *struct {
			InputTokens              int `json:"input_tokens"`
			PromptTokens             int `json:"prompt_tokens"`
			OutputTokens             int `json:"output_tokens"`
			CompletionTokens         int `json:"completion_tokens"`
			CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			CachedTokens             int `json:"cached_tokens"`
			CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
		}) {
			if u == nil {
				return
			}
			inTok := u.InputTokens
			if inTok == 0 {
				inTok = u.PromptTokens
			}
			outTok := u.OutputTokens
			if outTok == 0 {
				outTok = u.CompletionTokens
			}
			cacheRead := u.CacheReadInputTokens
			if cacheRead == 0 {
				cacheRead = u.CachedTokens
			}
			if inTok > 0 {
				lastUsage.InputTokens = inTok
			}
			if outTok > 0 {
				lastUsage.OutputTokens = outTok
			}
			if cacheRead > 0 {
				lastUsage.CacheReadTokens = cacheRead
			}
			if u.CacheCreationInputTokens > 0 {
				lastUsage.CacheWriteTokens = u.CacheCreationInputTokens
			}
		}

		br := bufio.NewReaderSize(reader, 64*1024)
		for {
			lineBytes, readErr := br.ReadBytes('\n')
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if line != "" && line[0] == '{' {
					var env grokStreamEnvelope
					if jerr := json.Unmarshal([]byte(line), &env); jerr == nil {
						captureUsage(env.Usage)
						switch env.Type {
						case "system", "init":
							ensureStart()
						case "stream_event":
							if env.Event != nil && env.Event.Delta != nil {
								switch env.Event.Delta.Type {
								case "text_delta":
									emitText(env.Event.Delta.Text)
								case "thinking_delta":
									emitThinking(env.Event.Delta.Thinking)
								}
							}
						case "content-delta", "content_delta", "text_delta", "delta":
							if env.Text != "" {
								emitText(env.Text)
							} else if s, ok := env.Delta.(string); ok && s != "" {
								emitText(s)
							} else if s, ok := env.Content.(string); ok && s != "" {
								emitText(s)
							}
						case "thinking", "thinking_delta":
							if env.Text != "" {
								emitThinking(env.Text)
							} else if s, ok := env.Delta.(string); ok && s != "" {
								emitThinking(s)
							} else if s, ok := env.Content.(string); ok && s != "" {
								emitThinking(s)
							}
						case "assistant", "message":
							if env.Message != nil && len(env.Message.Content) > 0 {
								if !sawTextDelta {
									for _, blk := range env.Message.Content {
										switch blk.Type {
										case "thinking":
											if !emitThinking(blk.Thinking) {
												break
											}
										case "text":
											if !emitText(blk.Text) {
												break
											}
										}
									}
								}
							} else if env.Role == "" || env.Role == "assistant" {
								if env.Text != "" {
									emitText(env.Text)
								} else if s, ok := env.Content.(string); ok && s != "" {
									emitText(s)
								}
							}
						case "error":
							msg := ""
							if env.Error != nil {
								msg = strings.TrimSpace(env.Error.Message)
							}
							if msg == "" {
								msg = strings.TrimSpace(env.Result)
							}
							if msg == "" {
								msg = "grok CLI returned an error event"
							}
							resultErr = formatCLIError(FormatGrokCLI, 0, msg)
						case "result":
							if env.IsError || strings.EqualFold(env.Status, "error") {
								msg := strings.TrimSpace(env.Result)
								if msg == "" && env.Error != nil {
									msg = strings.TrimSpace(env.Error.Message)
								}
								if msg == "" {
									msg = "grok CLI returned an error result"
								}
								resultErr = formatCLIError(FormatGrokCLI, 0, msg)
							} else if !sawTextDelta {
								if env.Result != "" {
									emitText(env.Result)
								} else if env.Text != "" {
									emitText(env.Text)
								}
							}
						}
					}
				}
			}
			if stoppedByCaller {
				break
			}
			if readErr != nil {
				if readErr != io.EOF {
					resultErr = fmt.Errorf("grok-cli: read stdout: %w", readErr)
				}
				break
			}
		}

		_ = reader.Close()
		waitErr := cmd.Wait()

		if stoppedByCaller {
			return
		}
		if ctx.Err() != nil {
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		if resultErr != nil {
			yield(llm.StreamEvent{}, resultErr)
			return
		}
		if waitErr != nil {
			stderrText := strings.TrimSpace(stderrBuf.String())
			if stderrText != "" {
				yield(llm.StreamEvent{}, formatCLIError(FormatGrokCLI, 0, stderrText))
			} else {
				yield(llm.StreamEvent{}, fmt.Errorf("grok-cli: process failed: %w", waitErr))
			}
			return
		}

		if !ensureStart() {
			return
		}
		if hasTools {
			for _, pe := range parser.Flush() {
				if !emit(pe) {
					return
				}
			}
		}
		stopReason := "end_turn"
		if hasTools && parser.ToolCallCount() > 0 {
			stopReason = "tool_use"
		}
		if !emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stopReason, Usage: lastUsage}) {
			return
		}
		emit(llm.StreamEvent{Type: llm.SEMessageStop})
	}
}
