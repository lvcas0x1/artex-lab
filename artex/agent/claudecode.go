package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// FormatClaudeCode routes LLM invocations through the locally authenticated
// Claude Code CLI using the user's Claude Code subscription (no API key required).
const FormatClaudeCode = "claude-code"

// DefaultClaudeModel is the default Claude Code model alias when none is set.
const DefaultClaudeModel = "sonnet"

// KnownClaudeModels lists the standard Claude Code model aliases and IDs
// surfaced in the UI model picker.
var KnownClaudeModels = []string{
	"sonnet",
	"opus",
	"haiku",
	"claude-sonnet-4-6",
	"claude-opus-4-7",
	"claude-opus-4-6",
	"claude-haiku-4-5",
}

const (
	toolCallOpenTag  = "<artex_tool_call>"
	toolCallCloseTag = "</artex_tool_call>"
)

// CLIAuthStatus describes a local CLI provider's availability and
// authentication state.
type CLIAuthStatus struct {
	Format           string `json:"format,omitempty"`
	Available        bool   `json:"available"`
	CLIPath          string `json:"cli_path"`
	Version          string `json:"version,omitempty"`
	LoggedIn         bool   `json:"logged_in"`
	AuthMethod       string `json:"auth_method,omitempty"`
	SubscriptionType string `json:"subscription_type,omitempty"`
	PlanTier         string `json:"plan_tier,omitempty"`
	Email            string `json:"email,omitempty"`
	OrgName          string `json:"org_name,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	Error            string `json:"error,omitempty"`
}

// ClaudeAuthStatus is a compatibility alias for CLIAuthStatus.
type ClaudeAuthStatus = CLIAuthStatus

// resolveCLIBinary locates a CLI executable with deterministic precedence:
// explicit path -> envVar override -> PATH -> common macOS/Linux install paths.
func resolveCLIBinary(explicit, envVar, binName string, extraPaths ...string) (string, error) {
	checkCandidate := func(c string) (string, bool) {
		c = strings.TrimSpace(c)
		if c == "" {
			return "", false
		}
		if strings.ContainsRune(c, os.PathSeparator) {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c, true
			}
			return "", false
		}
		if found, err := exec.LookPath(c); err == nil && found != "" {
			return found, true
		}
		return "", false
	}

	if p := strings.TrimSpace(explicit); p != "" {
		if resolved, ok := checkCandidate(p); ok {
			return resolved, nil
		}
		return "", fmt.Errorf("CLI binary %q not found", p)
	}
	if envVar != "" {
		if p := strings.TrimSpace(os.Getenv(envVar)); p != "" {
			if resolved, ok := checkCandidate(p); ok {
				return resolved, nil
			}
			return "", fmt.Errorf("CLI binary %q (from %s) not found", p, envVar)
		}
	}
	if found, err := exec.LookPath(binName); err == nil && found != "" {
		return found, nil
	}
	home, _ := os.UserHomeDir()
	common := []string{
		filepath.Join("/opt/homebrew/bin", binName),
		filepath.Join("/usr/local/bin", binName),
		filepath.Join("/usr/bin", binName),
	}
	if home != "" {
		common = append(common,
			filepath.Join(home, ".local", "bin", binName),
			filepath.Join(home, ".npm-global", "bin", binName),
		)
	}
	common = append(common, extraPaths...)
	for _, c := range common {
		if resolved, ok := checkCandidate(c); ok {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("CLI binary %q not found in PATH or standard installation locations", binName)
}

// ResolveClaudeCLI locates the Claude Code CLI binary. An explicit path (or
// ARTEX_CLAUDE_BIN) takes precedence, followed by PATH and common macOS/Linux
// installation locations so background daemons with a minimal PATH still work.
func ResolveClaudeCLI(explicit string) (string, error) {
	var extra []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		extra = append(extra, filepath.Join(home, ".claude", "local", "claude"))
	}
	resolved, err := resolveCLIBinary(explicit, "ARTEX_CLAUDE_BIN", "claude", extra...)
	if err != nil {
		if strings.TrimSpace(explicit) != "" {
			return "", fmt.Errorf("Claude Code CLI (%q) not found: verify the path or install Claude Code", explicit)
		}
		return "", fmt.Errorf("Claude Code CLI (claude) not found: install Claude Code and run `claude login`")
	}
	return resolved, nil
}

// CheckClaudeAuth inspects the local Claude Code CLI binary and subscription
// login status via `claude auth status`.
func CheckClaudeAuth(ctx context.Context, cliPath string) ClaudeAuthStatus {
	resolved, err := ResolveClaudeCLI(cliPath)
	if err != nil {
		return ClaudeAuthStatus{Format: FormatClaudeCode, Available: false, Error: err.Error()}
	}
	status := ClaudeAuthStatus{
		Format:    FormatClaudeCode,
		Available: true,
		CLIPath:   resolved,
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Read version best-effort.
	vcmd := exec.CommandContext(cctx, resolved, "--version")
	vcmd.Env = cleanClaudeEnv("")
	if out, verr := vcmd.Output(); verr == nil {
		status.Version = strings.TrimSpace(string(out))
	}

	// Read subscription auth status.
	acmd := exec.CommandContext(cctx, resolved, "auth", "status")
	acmd.Env = cleanClaudeEnv("")
	out, aerr := acmd.CombinedOutput()
	raw := strings.TrimSpace(string(out))
	if start := strings.IndexByte(raw, '{'); start >= 0 {
		if end := strings.LastIndexByte(raw, '}'); end > start {
			raw = raw[start : end+1]
		}
	}
	var parsed struct {
		LoggedIn         bool   `json:"loggedIn"`
		AuthMethod       string `json:"authMethod"`
		SubscriptionType string `json:"subscriptionType"`
		PlanTier         string `json:"planTier"`
		Email            string `json:"email"`
		OrgName          string `json:"orgName"`
		LoginExpiresAt   string `json:"loginExpiresAt"`
	}
	if jerr := json.Unmarshal([]byte(raw), &parsed); jerr == nil {
		status.LoggedIn = parsed.LoggedIn
		status.AuthMethod = parsed.AuthMethod
		status.SubscriptionType = parsed.SubscriptionType
		status.PlanTier = parsed.PlanTier
		status.Email = parsed.Email
		status.OrgName = parsed.OrgName
		status.ExpiresAt = parsed.LoginExpiresAt
		if !status.LoggedIn {
			status.Error = "Claude Code CLI is not logged in. Run `claude login` in your terminal to sign in with your subscription."
		}
		return status
	}
	if aerr != nil {
		status.Error = fmt.Sprintf("Failed to check Claude Code login status: %v (%s)", aerr, clipBody(string(out)))
	} else {
		status.Error = fmt.Sprintf("Failed to parse `claude auth status` output: %s", clipBody(string(out)))
	}
	return status
}

// ClaudeCodeProvider implements norma's llm.Provider by invoking the locally
// authenticated Claude Code CLI (`claude -p`) with the user's subscription.
// Built-in CLI tools and user MCP configs are explicitly disabled (`--tools ""`
// and `--strict-mcp-config`) so every ARTEX tool, approval guard, and MITM
// proxy hook continues to execute strictly inside ARTEX's Go runtime.
type ClaudeCodeProvider struct {
	cliPath         string
	model           string
	proxy           string
	thinkingType    string
	reasoningEffort string
	maxTokens       int
	retry           RetryConfig
	limiter         *cliRateLimiter
}

// NewClaudeCodeProvider validates cfg and builds a ClaudeCodeProvider.
func NewClaudeCodeProvider(cfg Config) (*ClaudeCodeProvider, error) {
	cliPath, err := ResolveClaudeCLI(cfg.CLIPath)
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
		model = DefaultClaudeModel
	}
	var lim *cliRateLimiter
	if cfg.RatePerSecond > 0 || cfg.RatePerMinute > 0 {
		lim = newCLIRateLimiter(cfg.RatePerSecond, cfg.RatePerMinute)
	}
	return &ClaudeCodeProvider{
		cliPath:         cliPath,
		model:           model,
		proxy:           proxy,
		thinkingType:    strings.TrimSpace(cfg.ThinkingType),
		reasoningEffort: strings.TrimSpace(cfg.ReasoningEffort),
		maxTokens:       cfg.MaxTokens,
		retry:           cfg.Retry,
		limiter:         lim,
	}, nil
}

func validateProxyURL(proxy string) error {
	proxyURL, err := url.Parse(proxy)
	if err != nil {
		return fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
	}
	switch proxyURL.Scheme {
	case "http", "https", "socks5":
		return nil
	case "":
		return fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
	default:
		return fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
	}
}

// cleanClaudeEnv builds the child environment for `claude` while stripping
// API-key and third-party provider variables so Claude Code always authenticates
// via the user's Claude Code subscription rather than billing an API key, and
// stripping nested-session markers so ARTEX can even run inside a Claude session.
func cleanClaudeEnv(proxy string) []string {
	blocked := map[string]bool{
		"ANTHROPIC_API_KEY":             true,
		"ANTHROPIC_AUTH_TOKEN":          true,
		"ANTHROPIC_BASE_URL":            true,
		"CLAUDE_CODE_USE_BEDROCK":       true,
		"CLAUDE_CODE_USE_VERTEX":        true,
		"CLAUDE_CODE_USE_FOUNDRY":       true,
		"CLAUDECODE":                    true,
		"CLAUDE_CODE_ENTRYPOINT":        true,
		"CLAUDE_CODE_MAX_OUTPUT_TOKENS": true,
		"MAX_THINKING_TOKENS":           true,
	}
	if proxy != "" {
		blocked["HTTP_PROXY"] = true
		blocked["HTTPS_PROXY"] = true
		blocked["ALL_PROXY"] = true
		blocked["http_proxy"] = true
		blocked["https_proxy"] = true
		blocked["all_proxy"] = true
	}
	src := os.Environ()
	env := make([]string, 0, len(src)+8)
	for _, kv := range src {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || blocked[k] {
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

// Stream implements llm.Provider by streaming `claude -p --output-format stream-json`.
func (p *ClaudeCodeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.limiter != nil {
			if err := p.limiter.Wait(ctx); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
		maxRetries := p.connectRetries()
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
			if err := waitRetryDelay(ctx, p.connectRetryDelay(attempt)); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
		}
	}
}

// Complete implements llm.Provider for atomic non-streaming callers by folding
// the Claude Code stream through llm.Accumulator.
func (p *ClaudeCodeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *ClaudeCodeProvider) connectRetries() int {
	if p.retry.ConnectAttempts == 0 {
		return 3
	}
	if p.retry.ConnectAttempts < 0 {
		return 0
	}
	return p.retry.ConnectAttempts
}

func (p *ClaudeCodeProvider) connectRetryDelay(attempt int) time.Duration {
	if p.retry.ConnectInterval > 0 {
		return p.retry.ConnectInterval
	}
	d := 500 * time.Millisecond << attempt
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d
}

func waitRetryDelay(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// isRetryableClaudeError mirrors norma/llm's pre-stream retry policy: retry
// transient rate-limit / overload / network glitches, never retry canceled
// contexts, auth failures (401/403), quota exhaustion (402), or bad requests (400).
func isRetryableClaudeError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	if IsQuotaExhaustedMessage(msg) {
		return false
	}
	lower := strings.ToLower(msg)
	for _, hard := range []string{
		"status 400", "status 401", "status 402", "status 403", "status 404",
		"not logged in", "please run /login", "claude login", "invalid model",
	} {
		if strings.Contains(lower, hard) {
			return false
		}
	}
	for _, transient := range []string{
		"status 408", "status 429", "status 500", "status 502", "status 503", "status 504", "status 529",
		"overloaded", "rate limit", "too many requests", "connection reset", "eof", "timeout", "temporarily unavailable",
	} {
		if strings.Contains(lower, transient) {
			return true
		}
	}
	return false
}

func (p *ClaudeCodeProvider) effectiveThinkingDisabled(req llm.CompletionRequest) bool {
	if req.Thinking == "disabled" {
		return true
	}
	if req.Thinking == "enabled" {
		return false
	}
	return p.thinkingType == "disabled"
}

func (p *ClaudeCodeProvider) effectiveEffort(req llm.CompletionRequest) string {
	if p.effectiveThinkingDisabled(req) {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(p.reasoningEffort)) {
	case "low", "medium", "high", "xhigh", "max":
		return strings.ToLower(strings.TrimSpace(p.reasoningEffort))
	default:
		return ""
	}
}

func (p *ClaudeCodeProvider) effectiveMaxTokens(req llm.CompletionRequest) int {
	if req.MaxTokens > 0 {
		return req.MaxTokens
	}
	return p.maxTokens
}

func (p *ClaudeCodeProvider) streamOnce(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		systemPrompt := buildClaudeSystemPrompt(req.System, req.Tools)
		userPrompt := buildClaudeUserPrompt(req.Messages, len(req.Tools) > 0)

		var sysFile string
		if systemPrompt != "" {
			f, err := os.CreateTemp("", "artex-claude-sys-*.txt")
			if err != nil {
				yield(llm.StreamEvent{}, fmt.Errorf("claude-code: create system prompt file: %w", err))
				return
			}
			sysFile = f.Name()
			if _, werr := f.WriteString(systemPrompt); werr != nil {
				_ = f.Close()
				_ = os.Remove(sysFile)
				yield(llm.StreamEvent{}, fmt.Errorf("claude-code: write system prompt file: %w", werr))
				return
			}
			_ = f.Close()
			defer os.Remove(sysFile)
		}

		args := []string{
			"-p",
			"--model", p.model,
			"--tools", "",
			"--strict-mcp-config",
			"--disable-slash-commands",
			"--no-session-persistence",
			"--setting-sources", "",
			"--output-format", "stream-json",
			"--verbose",
			"--include-partial-messages",
		}
		if effort := p.effectiveEffort(req); effort != "" {
			args = append(args, "--effort", effort)
		}
		if sysFile != "" {
			args = append(args, "--system-prompt-file", sysFile)
		}

		// Record raw request snapshot when LLM recording / test capture is active.
		capt := llmrec.CaptureFrom(ctx)
		if capt != nil {
			reqSnap, _ := json.Marshal(map[string]any{
				"cli":           p.cliPath,
				"model":         p.model,
				"effort":        p.effectiveEffort(req),
				"max_tokens":    p.effectiveMaxTokens(req),
				"tools_count":   len(req.Tools),
				"system_prompt": systemPrompt,
				"user_prompt":   userPrompt,
			})
			capt.SetRequest(string(reqSnap))
		}

		cmd := exec.CommandContext(ctx, p.cliPath, args...)
		env := cleanClaudeEnv(p.proxy)
		if p.effectiveThinkingDisabled(req) {
			env = append(env, "MAX_THINKING_TOKENS=0")
		}
		if mt := p.effectiveMaxTokens(req); mt > 0 {
			env = append(env, fmt.Sprintf("CLAUDE_CODE_MAX_OUTPUT_TOKENS=%d", mt))
		}
		cmd.Env = env
		cmd.Stdin = strings.NewReader(userPrompt)

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("claude-code: stdout pipe: %w", err))
			return
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			yield(llm.StreamEvent{}, fmt.Errorf("claude-code: start %s: %w", p.cliPath, err))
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
			sawStreamEvents  bool
			sawMessageStart  bool
			sawMessageDelta  bool
			sawMessageStop   bool
			stopReason       string
			inputUsageSent   bool
			outputTokensSent int
			lastUsage        llm.Usage
			fallbackText     strings.Builder
			fallbackThinking strings.Builder
			resultErr        error
			stoppedByCaller  bool
		)

		emit := func(ev llm.StreamEvent) bool {
			if !yield(ev, nil) {
				stoppedByCaller = true
				return false
			}
			return true
		}

		br := bufio.NewReaderSize(reader, 64*1024)
		for {
			lineBytes, readErr := br.ReadBytes('\n')
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if line != "" && line[0] == '{' {
					var env ccEnvelope
					if jerr := json.Unmarshal([]byte(line), &env); jerr == nil {
						switch env.Type {
						case "stream_event":
							sawStreamEvents = true
							if env.Event == nil {
								break
							}
							ev := env.Event
							switch ev.Type {
							case "message_start":
								if ev.Message != nil {
									u := ccUsageToInputLLM(ev.Message.Usage)
									lastUsage = ccUsageToFullLLM(ev.Message.Usage)
									inputUsageSent = true
									sawMessageStart = true
									if !emit(llm.StreamEvent{Type: llm.SEMessageStart, Usage: u}) {
										break
									}
								}
							case "content_block_delta":
								if ev.Delta == nil {
									break
								}
								switch ev.Delta.Type {
								case "text_delta":
									if ev.Delta.Text == "" {
										break
									}
									if hasTools {
										for _, pe := range parser.Feed(ev.Delta.Text) {
											if !emit(pe) {
												break
											}
										}
									} else {
										if !emit(llm.StreamEvent{Type: llm.SETextDelta, Text: ev.Delta.Text}) {
											break
										}
									}
								case "thinking_delta":
									if ev.Delta.Thinking != "" {
										if !emit(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: ev.Delta.Thinking}) {
											break
										}
									}
								case "signature_delta":
									if ev.Delta.Signature != "" {
										if !emit(llm.StreamEvent{Type: llm.SEThinkingSignature, Text: ev.Delta.Signature}) {
											break
										}
									}
								}
							case "message_delta":
								if ev.Delta != nil && ev.Delta.StopReason != "" {
									stopReason = ev.Delta.StopReason
								}
								if ev.Usage != nil {
									full := ccUsageToFullLLM(ev.Usage)
									if full.InputTokens > 0 || full.CacheReadTokens > 0 || full.CacheWriteTokens > 0 {
										lastUsage.InputTokens = full.InputTokens
										lastUsage.CacheReadTokens = full.CacheReadTokens
										lastUsage.CacheWriteTokens = full.CacheWriteTokens
									}
									if full.OutputTokens > lastUsage.OutputTokens {
										lastUsage.OutputTokens = full.OutputTokens
									}
								}
								// Defer emitting SEMessageDelta until parser flush so StopReason
								// accurately reflects whether any <artex_tool_call> was emitted.
							case "message_stop":
								if hasTools {
									for _, pe := range parser.Flush() {
										if !emit(pe) {
											break
										}
									}
								}
								if !stoppedByCaller {
									finalStop := stopReason
									if hasTools && parser.ToolCallCount() > 0 {
										finalStop = "tool_use"
									} else if finalStop == "" {
										finalStop = "end_turn"
									}
									deltaUsage := llm.Usage{}
									if !inputUsageSent {
										deltaUsage.InputTokens = lastUsage.InputTokens
										deltaUsage.CacheReadTokens = lastUsage.CacheReadTokens
										deltaUsage.CacheWriteTokens = lastUsage.CacheWriteTokens
										inputUsageSent = true
									}
									if lastUsage.OutputTokens > outputTokensSent {
										deltaUsage.OutputTokens = lastUsage.OutputTokens - outputTokensSent
										outputTokensSent = lastUsage.OutputTokens
									}
									sawMessageDelta = true
									if !emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: finalStop, Usage: deltaUsage}) {
										break
									}
									sawMessageStop = true
									emit(llm.StreamEvent{Type: llm.SEMessageStop})
								}
							}

						case "assistant":
							if !sawStreamEvents && env.Message != nil {
								for _, blk := range env.Message.Content {
									switch blk.Type {
									case "thinking":
										fallbackThinking.WriteString(blk.Thinking)
									case "text":
										fallbackText.WriteString(blk.Text)
									}
								}
								if env.Message.Usage != nil {
									lastUsage = ccUsageToFullLLM(env.Message.Usage)
								}
							}

						case "result":
							if env.Usage != nil {
								u := ccUsageToFullLLM(env.Usage)
								if u.InputTokens > 0 || u.CacheReadTokens > 0 || u.CacheWriteTokens > 0 {
									lastUsage.InputTokens = u.InputTokens
									lastUsage.CacheReadTokens = u.CacheReadTokens
									lastUsage.CacheWriteTokens = u.CacheWriteTokens
								}
								if u.OutputTokens > lastUsage.OutputTokens {
									lastUsage.OutputTokens = u.OutputTokens
								}
							}
							if env.StopReason != "" && stopReason == "" {
								stopReason = env.StopReason
							}
							if env.IsError {
								errMsg := strings.TrimSpace(env.Result)
								if errMsg == "" && len(env.Errors) > 0 {
									errMsg = strings.Join(env.Errors, "; ")
								}
								if errMsg == "" {
									errMsg = "claude CLI returned an error result"
								}
								resultErr = formatClaudeCLIError(env.APIErrorStatus, errMsg)
							} else if !sawStreamEvents && fallbackText.Len() == 0 && env.Result != "" {
								fallbackText.WriteString(env.Result)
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
					resultErr = fmt.Errorf("claude-code: read stdout: %w", readErr)
				}
				break
			}
		}

		// Close reader & reap child process cleanly.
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
				yield(llm.StreamEvent{}, formatClaudeCLIError(0, stderrText))
			} else {
				yield(llm.StreamEvent{}, fmt.Errorf("claude-code: process failed: %w", waitErr))
			}
			return
		}

		// Fallback path when CLI emitted assistant/result frames without stream_events.
		if !sawStreamEvents {
			if !sawMessageStart {
				inU := llm.Usage{
					InputTokens:      lastUsage.InputTokens,
					CacheReadTokens:  lastUsage.CacheReadTokens,
					CacheWriteTokens: lastUsage.CacheWriteTokens,
				}
				inputUsageSent = true
				sawMessageStart = true
				if !emit(llm.StreamEvent{Type: llm.SEMessageStart, Usage: inU}) {
					return
				}
			}
			if fallbackThinking.Len() > 0 {
				if !emit(llm.StreamEvent{Type: llm.SEThinkingDelta, Text: fallbackThinking.String()}) {
					return
				}
			}
			if fallbackText.Len() > 0 {
				if hasTools {
					for _, pe := range parser.Feed(fallbackText.String()) {
						if !emit(pe) {
							return
						}
					}
					for _, pe := range parser.Flush() {
						if !emit(pe) {
							return
						}
					}
				} else {
					if !emit(llm.StreamEvent{Type: llm.SETextDelta, Text: fallbackText.String()}) {
						return
					}
				}
			}
		} else if hasTools && !sawMessageStop {
			for _, pe := range parser.Flush() {
				if !emit(pe) {
					return
				}
			}
		}

		if !sawMessageDelta {
			finalStop := stopReason
			if hasTools && parser.ToolCallCount() > 0 {
				finalStop = "tool_use"
			} else if finalStop == "" {
				finalStop = "end_turn"
			}
			deltaUsage := llm.Usage{}
			if !inputUsageSent {
				deltaUsage.InputTokens = lastUsage.InputTokens
				deltaUsage.CacheReadTokens = lastUsage.CacheReadTokens
				deltaUsage.CacheWriteTokens = lastUsage.CacheWriteTokens
			}
			if lastUsage.OutputTokens > outputTokensSent {
				deltaUsage.OutputTokens = lastUsage.OutputTokens - outputTokensSent
			}
			if !emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: finalStop, Usage: deltaUsage}) {
				return
			}
		}
		if !sawMessageStop {
			emit(llm.StreamEvent{Type: llm.SEMessageStop})
		}
	}
}

// formatCLIError normalizes local CLI provider errors into the status-tagged
// format that llmpool, task_llm, and IsQuotaExhaustedMessage expect.
func formatCLIError(provider string, apiStatus int, msg string) error {
	msg = strings.TrimSpace(msg)
	lower := strings.ToLower(msg)
	if apiStatus == 0 {
		switch {
		case strings.Contains(lower, "not logged in"),
			strings.Contains(lower, "please run /login"),
			strings.Contains(lower, "invalid_api_key"),
			strings.Contains(lower, "authentication_error"),
			strings.Contains(lower, "unauthorized"),
			strings.Contains(lower, "unauthenticated"),
			strings.Contains(lower, "oauth token") && strings.Contains(lower, "expired"):
			apiStatus = 401
		case IsQuotaExhaustedMessage(msg):
			apiStatus = 402
		case strings.Contains(lower, "overloaded"),
			strings.Contains(lower, "overloaded_error"):
			apiStatus = 529
		case strings.Contains(lower, "rate_limit"),
			strings.Contains(lower, "rate limit"),
			strings.Contains(lower, "too many requests"):
			apiStatus = 429
		}
	} else if apiStatus == 429 && IsQuotaExhaustedMessage(msg) {
		apiStatus = 402
	}
	if apiStatus > 0 {
		return fmt.Errorf("%s: status %d: %s", provider, apiStatus, msg)
	}
	return fmt.Errorf("%s: %s", provider, msg)
}

func formatClaudeCLIError(apiStatus int, msg string) error {
	return formatCLIError(FormatClaudeCode, apiStatus, msg)
}

// --- Claude Code stream-json wire structs ---

type ccEnvelope struct {
	Type           string         `json:"type"`
	Subtype        string         `json:"subtype,omitempty"`
	Event          *ccStreamEvent `json:"event,omitempty"`
	Message        *ccMessage     `json:"message,omitempty"`
	Usage          *ccUsage       `json:"usage,omitempty"`
	StopReason     string         `json:"stop_reason,omitempty"`
	IsError        bool           `json:"is_error,omitempty"`
	Result         string         `json:"result,omitempty"`
	Errors         []string       `json:"errors,omitempty"`
	APIErrorStatus int            `json:"api_error_status,omitempty"`
}

type ccStreamEvent struct {
	Type    string     `json:"type"`
	Message *ccMessage `json:"message,omitempty"`
	Delta   *ccDelta   `json:"delta,omitempty"`
	Usage   *ccUsage   `json:"usage,omitempty"`
}

type ccMessage struct {
	Content []ccContentBlock `json:"content,omitempty"`
	Usage   *ccUsage         `json:"usage,omitempty"`
}

type ccContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Thinking string `json:"thinking,omitempty"`
}

type ccDelta struct {
	Type       string `json:"type"`
	Text       string `json:"text,omitempty"`
	Thinking   string `json:"thinking,omitempty"`
	Signature  string `json:"signature,omitempty"`
	StopReason string `json:"stop_reason,omitempty"`
}

type ccUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
}

func ccUsageToInputLLM(u *ccUsage) llm.Usage {
	if u == nil {
		return llm.Usage{}
	}
	return llm.Usage{
		InputTokens:      u.InputTokens,
		CacheReadTokens:  u.CacheReadInputTokens,
		CacheWriteTokens: u.CacheCreationInputTokens,
	}
}

func ccUsageToFullLLM(u *ccUsage) llm.Usage {
	if u == nil {
		return llm.Usage{}
	}
	return llm.Usage{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadInputTokens,
		CacheWriteTokens: u.CacheCreationInputTokens,
	}
}

// --- Prompt construction for system + tools + multi-turn messages ---

func buildClaudeSystemPrompt(segments []string, tools []llm.ToolSchema) string {
	parts := make([]string, 0, len(segments)+1)
	for _, s := range segments {
		if s = strings.TrimSpace(s); s != "" {
			parts = append(parts, s)
		}
	}
	if len(tools) > 0 {
		parts = append(parts, buildToolProtocolPrompt(tools))
	}
	return strings.Join(parts, "\n\n")
}

func buildToolProtocolPrompt(tools []llm.ToolSchema) string {
	var b strings.Builder
	b.WriteString("## Host Tool Invocation Protocol\n")
	b.WriteString("You do not have built-in CLI tools in this runtime. Instead, the host runtime provides the tools listed below.\n")
	b.WriteString("To invoke a tool, emit one or more blocks using this exact XML wrapper containing strict JSON:\n")
	b.WriteString(toolCallOpenTag + "\n")
	b.WriteString(`{"name": "<tool_name>", "input": {<arguments_object>}}` + "\n")
	b.WriteString(toolCallCloseTag + "\n\n")
	b.WriteString("Strict rules:\n")
	b.WriteString("1. Only call tools declared in the Available Tools catalog below, using exact tool names and argument schemas.\n")
	b.WriteString("2. Inside " + toolCallOpenTag + "..." + toolCallCloseTag + ", output ONLY a single valid JSON object with keys \"name\" (string) and \"input\" (JSON object). Do NOT wrap it in markdown fences.\n")
	b.WriteString("3. You may emit multiple " + toolCallOpenTag + " blocks in one response to run independent tools in parallel.\n")
	b.WriteString("4. Whenever you emit any " + toolCallOpenTag + " block, STOP after the closing tag and wait for the host to supply <artex_tool_result>. Never fabricate tool results.\n")
	b.WriteString("5. When no tool call is needed (final response), respond directly without any " + toolCallOpenTag + " tag.\n\n")
	b.WriteString("### Available Tools\n")
	b.WriteString("```json\n")
	enc, err := json.Marshal(tools)
	if err == nil {
		b.Write(enc)
	} else {
		b.WriteString("[]")
	}
	b.WriteString("\n```")
	return b.String()
}

func buildClaudeUserPrompt(messages []llm.Message, hasTools bool) string {
	if len(messages) == 0 {
		return ""
	}
	// Fast path for a single plain user text message (common for TestConnection,
	// intercept judge, compaction, and first-turn prompts).
	if len(messages) == 1 && messages[0].Role == llm.RoleUser && isPureTextMessage(messages[0]) {
		return messages[0].Text()
	}

	var b strings.Builder
	b.WriteString("[CONVERSATION HISTORY]\n")
	for _, msg := range messages {
		fmt.Fprintf(&b, "<turn role=%q>\n", string(msg.Role))
		for _, blk := range msg.Content {
			switch blk.Type {
			case llm.BlockText:
				if blk.Text != "" {
					b.WriteString(blk.Text)
					if !strings.HasSuffix(blk.Text, "\n") {
						b.WriteByte('\n')
					}
				}
			case llm.BlockToolUse:
				inputRaw := strings.TrimSpace(string(blk.Input))
				if inputRaw == "" || !json.Valid([]byte(inputRaw)) {
					inputRaw = "{}"
				}
				payload, _ := json.Marshal(struct {
					Name  string          `json:"name"`
					Input json.RawMessage `json:"input"`
				}{
					Name:  blk.Name,
					Input: json.RawMessage(inputRaw),
				})
				fmt.Fprintf(&b, "%s\n%s\n%s\n", toolCallOpenTag, string(payload), toolCallCloseTag)
			case llm.BlockToolResult:
				fmt.Fprintf(&b, "<artex_tool_result tool_use_id=%q is_error=\"%t\">\n", blk.ToolUseID, blk.IsError)
				writeToolResultContent(&b, blk.Content)
				b.WriteString("</artex_tool_result>\n")
			case llm.BlockThinking:
				// Intentionally omitted from history replay to save context tokens.
			}
		}
		b.WriteString("</turn>\n")
	}
	if hasTools {
		b.WriteString("[END OF HISTORY — Respond as assistant for the next turn. Emit " + toolCallOpenTag + " blocks when calling tools, or plain text when done.]")
	} else {
		b.WriteString("[END OF HISTORY — Respond as assistant for the next turn.]")
	}
	return b.String()
}

func isPureTextMessage(m llm.Message) bool {
	if len(m.Content) == 0 {
		return false
	}
	for _, b := range m.Content {
		if b.Type != llm.BlockText {
			return false
		}
	}
	return true
}

func writeToolResultContent(b *strings.Builder, blocks []llm.ContentBlock) {
	for _, c := range blocks {
		if c.Text != "" {
			b.WriteString(c.Text)
			if !strings.HasSuffix(c.Text, "\n") {
				b.WriteByte('\n')
			}
		}
		if len(c.Content) > 0 {
			writeToolResultContent(b, c.Content)
		}
	}
}

// --- Streaming parser for <artex_tool_call> blocks ---

var toolCallIDSeq atomic.Uint64

type toolCallStreamParser struct {
	buf      string
	inCall   bool
	numCalls int
}

func newToolCallStreamParser() *toolCallStreamParser {
	return &toolCallStreamParser{}
}

func (p *toolCallStreamParser) ToolCallCount() int {
	return p.numCalls
}

func (p *toolCallStreamParser) Feed(chunk string) []llm.StreamEvent {
	p.buf += chunk
	var events []llm.StreamEvent

	for len(p.buf) > 0 {
		if !p.inCall {
			idx := strings.Index(p.buf, toolCallOpenTag)
			if idx >= 0 {
				if idx > 0 {
					events = append(events, llm.StreamEvent{Type: llm.SETextDelta, Text: p.buf[:idx]})
				}
				p.buf = p.buf[idx+len(toolCallOpenTag):]
				p.inCall = true
				continue
			}
			// Hold back a potential partial open-tag prefix at the end of buf.
			keep := partialSuffixMatch(p.buf, toolCallOpenTag)
			emitLen := len(p.buf) - keep
			if emitLen > 0 {
				events = append(events, llm.StreamEvent{Type: llm.SETextDelta, Text: p.buf[:emitLen]})
				p.buf = p.buf[emitLen:]
			}
			break
		}

		// Inside <artex_tool_call>: look for closing tag.
		idx := strings.Index(p.buf, toolCallCloseTag)
		if idx < 0 {
			break
		}
		rawBody := p.buf[:idx]
		p.buf = p.buf[idx+len(toolCallCloseTag):]
		p.inCall = false

		if evs, ok := p.parseToolCall(rawBody); ok {
			events = append(events, evs...)
		} else if trimmed := strings.TrimSpace(rawBody); trimmed != "" {
			// Malformed payload: preserve it as visible text rather than silently dropping.
			events = append(events, llm.StreamEvent{
				Type: llm.SETextDelta,
				Text: toolCallOpenTag + rawBody + toolCallCloseTag,
			})
		}
	}
	return events
}

func (p *toolCallStreamParser) Flush() []llm.StreamEvent {
	if p.buf == "" {
		return nil
	}
	rem := p.buf
	p.buf = ""
	if p.inCall {
		p.inCall = false
		if evs, ok := p.parseToolCall(rem); ok {
			return evs
		}
		return []llm.StreamEvent{{Type: llm.SETextDelta, Text: toolCallOpenTag + rem}}
	}
	return []llm.StreamEvent{{Type: llm.SETextDelta, Text: rem}}
}

func (p *toolCallStreamParser) parseToolCall(raw string) ([]llm.StreamEvent, bool) {
	s := strings.TrimSpace(raw)
	// Strip optional ```json ... ``` wrapper if the model added fences inside the tag.
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = s[nl+1:]
		}
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "```"))
	}
	var parsed struct {
		Name      string          `json:"name"`
		Input     json.RawMessage `json:"input"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal([]byte(s), &parsed); err != nil {
		return nil, false
	}
	name := strings.TrimSpace(parsed.Name)
	if name == "" {
		return nil, false
	}
	inputRaw := strings.TrimSpace(string(parsed.Input))
	if inputRaw == "" {
		inputRaw = strings.TrimSpace(string(parsed.Arguments))
	}
	if inputRaw == "" || !json.Valid([]byte(inputRaw)) {
		inputRaw = "{}"
	}
	// If the model encoded input as a JSON string of an object, unwrap it once.
	if len(inputRaw) >= 2 && inputRaw[0] == '"' {
		var unquoted string
		if err := json.Unmarshal([]byte(inputRaw), &unquoted); err == nil {
			unquoted = strings.TrimSpace(unquoted)
			if json.Valid([]byte(unquoted)) && strings.HasPrefix(unquoted, "{") {
				inputRaw = unquoted
			}
		}
	}
	p.numCalls++
	id := fmt.Sprintf("toolu_cc_%d_%d", time.Now().UnixNano(), toolCallIDSeq.Add(1))
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: inputRaw},
	}, true
}

// partialSuffixMatch returns the length of the longest non-empty suffix of s
// that is a strict prefix of target.
func partialSuffixMatch(s, target string) int {
	maxLen := len(target) - 1
	if len(s) < maxLen {
		maxLen = len(s)
	}
	for n := maxLen; n > 0; n-- {
		if strings.HasSuffix(s, target[:n]) {
			return n
		}
	}
	return 0
}

// --- Shared per-provider rate limiter (per-second and/or per-minute) ---

type cliRateLimiter struct {
	mu           sync.Mutex
	perSecondGap time.Duration
	perMinuteCap int
	lastReq      time.Time
	minuteWindow []time.Time
}

func newCLIRateLimiter(perSecond, perMinute float64) *cliRateLimiter {
	rl := &cliRateLimiter{}
	if perSecond > 0 {
		rl.perSecondGap = time.Duration(float64(time.Second) / perSecond)
	}
	if perMinute > 0 {
		c := int(perMinute)
		if c < 1 {
			c = 1
		}
		rl.perMinuteCap = c
	}
	return rl
}

func (rl *cliRateLimiter) Wait(ctx context.Context) error {
	for {
		rl.mu.Lock()
		now := time.Now()
		var wait time.Duration
		if rl.perSecondGap > 0 && !rl.lastReq.IsZero() {
			if next := rl.lastReq.Add(rl.perSecondGap); next.After(now) {
				wait = next.Sub(now)
			}
		}
		if rl.perMinuteCap > 0 {
			cutoff := now.Add(-time.Minute)
			keep := rl.minuteWindow[:0]
			for _, ts := range rl.minuteWindow {
				if ts.After(cutoff) {
					keep = append(keep, ts)
				}
			}
			rl.minuteWindow = keep
			if len(rl.minuteWindow) >= rl.perMinuteCap {
				if mwait := rl.minuteWindow[0].Add(time.Minute).Sub(now); mwait > wait {
					wait = mwait
				}
			}
		}
		if wait <= 0 {
			rl.lastReq = now
			if rl.perMinuteCap > 0 {
				rl.minuteWindow = append(rl.minuteWindow, now)
			}
			rl.mu.Unlock()
			return nil
		}
		rl.mu.Unlock()

		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}
