package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func writeFakeCLI(t *testing.T, name, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigDispatchAndFormatDefaults(t *testing.T) {
	t.Parallel()
	if got := (Config{}).Provider(); got != FormatClaudeCode {
		t.Fatalf("empty Config.Provider()=%q, want %q", got, FormatClaudeCode)
	}
	if got := NormalizeFormat("  GEMINI-CLI "); got != FormatGeminiCLI {
		t.Fatalf("NormalizeFormat=%q, want %q", got, FormatGeminiCLI)
	}
	if got := NormalizeFormat("codex-cli"); got != FormatCodexCLI {
		t.Fatalf("NormalizeFormat=%q, want %q", got, FormatCodexCLI)
	}
	if got := NormalizeFormat("unknown"); got != FormatClaudeCode {
		t.Fatalf("NormalizeFormat(unknown)=%q, want %q", got, FormatClaudeCode)
	}

	gCfg := ConfigFromFormat(FormatGeminiCLI, "", "", "")
	if gCfg.Provider() != FormatGeminiCLI || gCfg.Model != DefaultGeminiModel {
		t.Fatalf("ConfigFromFormat(gemini) = %+v", gCfg)
	}
	cCfg := ConfigFromFormat(FormatCodexCLI, "", "", "")
	if cCfg.Provider() != FormatCodexCLI || cCfg.Model != DefaultCodexModel {
		t.Fatalf("ConfigFromFormat(codex) = %+v", cCfg)
	}
	ccCfg := ConfigFrom("", "", "")
	if ccCfg.Provider() != FormatClaudeCode || ccCfg.Model != DefaultClaudeModel {
		t.Fatalf("ConfigFrom() = %+v", ccCfg)
	}
}

func TestGeminiCLIProviderStreamAndCapture(t *testing.T) {
	cli := writeFakeCLI(t, "gemini", `
stdin_data=$(cat)
if [ "$1" != "--output-format" ] || [ "$2" != "stream-json" ] || [ "$3" != "-m" ] || [ "$4" != "gemini-2.5-pro" ]; then
  echo "unexpected args: $*" >&2
  exit 1
fi
if [ "$HTTPS_PROXY" != "http://127.0.0.1:8888" ]; then
  echo "missing HTTPS_PROXY: $HTTPS_PROXY" >&2
  exit 1
fi
case "$stdin_data" in
  *"Host Tool Invocation Protocol"*) ;;
  *) echo "missing tool protocol in stdin" >&2; exit 1 ;;
esac
printf '%s\n' '{"type":"init","session_id":"gem-1","model":"gemini-2.5-pro"}'
printf '%s\n' '{"type":"message","role":"user","content":"echoed user prompt"}'
printf '%s\n' '{"type":"message","role":"assistant","content":"Scanning host.\n<artex_","delta":true}'
printf '%s\n' '{"type":"message","role":"assistant","content":"tool_call>{\"name\":\"ping\",\"input\":{\"host\":\"10.0.0.1\"}}</artex_tool_call>","delta":true}'
printf '%s\n' '{"type":"result","status":"success","stats":{"input_tokens":120,"output_tokens":34,"cached":50}}'
`)

	cfg := ConfigFromFormat(FormatGeminiCLI, "gemini-2.5-pro", cli, "http://127.0.0.1:8888")
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx, capt := llmrec.NewCapture(context.Background())
	req := llm.CompletionRequest{
		System:   []string{"You are a pentest worker."},
		Messages: []llm.Message{llm.UserText("ping 10.0.0.1")},
		Tools: []llm.ToolSchema{{
			Name:        "ping",
			Description: "ping a host",
			InputSchema: map[string]any{"type": "object"},
		}},
	}
	msg, stopReason, usage, err := prov.Complete(ctx, req)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if stopReason != "tool_use" {
		t.Fatalf("stopReason=%q, want tool_use", stopReason)
	}
	if usage.InputTokens != 120 || usage.OutputTokens != 34 || usage.CacheReadTokens != 50 {
		t.Fatalf("usage=%+v, want {InputTokens:120 OutputTokens:34 CacheReadTokens:50}", usage)
	}
	uses := msg.ToolUses()
	if len(uses) != 1 || uses[0].Name != "ping" {
		t.Fatalf("tool uses=%+v", uses)
	}
	var args map[string]string
	if err := json.Unmarshal(uses[0].Input, &args); err != nil || args["host"] != "10.0.0.1" {
		t.Fatalf("tool input=%s err=%v", uses[0].Input, err)
	}
	if capt.RawRequest() == "" || capt.RawResponse() == "" {
		t.Fatalf("expected raw capture populated: req=%d resp=%d", len(capt.RawRequest()), len(capt.RawResponse()))
	}
}

func TestGeminiCLIProviderAutoModelOmitsFlagAndHandlesError(t *testing.T) {
	cli := writeFakeCLI(t, "gemini", `
cat >/dev/null
for arg in "$@"; do
  if [ "$arg" = "-m" ]; then
    echo "-m should not be passed for auto model" >&2
    exit 1
  fi
done
printf '%s\n' '{"type":"error","severity":"error","message":"Quota exhausted for project"}'
`)
	cfg := ConfigFromFormat(FormatGeminiCLI, "auto", cli, "")
	cfg.Retry.ConnectAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	})
	if err == nil || !strings.Contains(err.Error(), "status 402") || !IsQuotaExhaustedMessage(err.Error()) {
		t.Fatalf("expected quota/402 error, got %v", err)
	}
}

func TestCheckGeminiAuth(t *testing.T) {
	cli := writeFakeCLI(t, "gemini", `
if [ "$1" = "--version" ]; then
  echo "0.9.1"
  exit 0
fi
exit 0
`)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GEMINI_API_KEY", "")

	// 1. Not logged in
	st := CheckGeminiAuth(context.Background(), cli)
	if !st.Available || st.LoggedIn || st.Version != "0.9.1" || st.Format != FormatGeminiCLI {
		t.Fatalf("logged-out status unexpected: %+v", st)
	}

	// 2. GEMINI_API_KEY fallback
	t.Setenv("GEMINI_API_KEY", "test-key")
	st = CheckGeminiAuth(context.Background(), cli)
	if !st.LoggedIn || st.AuthMethod != "api_key" {
		t.Fatalf("api_key status unexpected: %+v", st)
	}

	// 3. OAuth credentials + google_accounts.json take precedence
	gemDir := filepath.Join(home, ".gemini")
	if err := os.MkdirAll(gemDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gemDir, "oauth_creds.json"), []byte(`{"access_token":"tok","expiry_date":1767225600000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gemDir, "google_accounts.json"), []byte(`{"active":"alice@gmail.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st = CheckGeminiAuth(context.Background(), cli)
	if !st.LoggedIn || st.AuthMethod != "google_oauth" || st.Email != "alice@gmail.com" || st.ExpiresAt == "" {
		t.Fatalf("oauth status unexpected: %+v", st)
	}
}

func TestCodexCLIProviderStreamAndCapture(t *testing.T) {
	cli := writeFakeCLI(t, "codex", `
stdin_data=$(cat)
if [ -n "$OPENAI_API_KEY" ]; then
  echo "OPENAI_API_KEY must be stripped" >&2
  exit 1
fi
if [ "$HTTPS_PROXY" != "http://127.0.0.1:9999" ]; then
  echo "missing HTTPS_PROXY: $HTTPS_PROXY" >&2
  exit 1
fi
case "$*" in
  *"exec --json --skip-git-repo-check --ephemeral --ignore-user-config --no-subagents --disable shell_tool --disable unified_exec --disable apps --disable browser_use --disable computer_use --disable code_mode_host --sandbox read-only --color never"*) ;;
  *) echo "unexpected args: $*" >&2; exit 1 ;;
esac
case "$*" in
  *"Host Tool Invocation Protocol"*) ;;
  *) echo "missing tool protocol in developer_instructions" >&2; exit 1 ;;
esac
case "$*" in
  *"-m gpt-5.4 -c model_reasoning_effort=high -"*) ;;
  *) echo "missing model or effort flags: $*" >&2; exit 1 ;;
esac
case "$stdin_data" in
  *"scan example.com"*) ;;
  *) echo "missing user prompt in stdin" >&2; exit 1 ;;
esac
printf '%s\n' '{"type":"thread.started","thread_id":"th-1"}'
printf '%s\n' '{"type":"turn.started"}'
printf '%s\n' '{"type":"item.completed","item":{"id":"item_0","type":"agent_message","text":"Calling tool.\n<artex_tool_call>{\"name\":\"scan\",\"input\":{\"target\":\"example.com\"}}</artex_tool_call>"}}'
printf '%s\n' '{"type":"turn.completed","usage":{"input_tokens":500,"cached_input_tokens":300,"cache_write_input_tokens":40,"output_tokens":25,"reasoning_output_tokens":10}}'
`)
	t.Setenv("OPENAI_API_KEY", "sk-should-be-stripped")

	cfg := ConfigFromFormat(FormatCodexCLI, "gpt-5.4", cli, "http://127.0.0.1:9999")
	cfg.ReasoningEffort = "high"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx, capt := llmrec.NewCapture(context.Background())
	req := llm.CompletionRequest{
		System:   []string{"You are a pentest worker."},
		Messages: []llm.Message{llm.UserText("scan example.com")},
		Tools: []llm.ToolSchema{{
			Name:        "scan",
			Description: "scan a host",
			InputSchema: map[string]any{"type": "object"},
		}},
	}
	msg, stopReason, usage, err := prov.Complete(ctx, req)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if stopReason != "tool_use" {
		t.Fatalf("stopReason=%q, want tool_use", stopReason)
	}
	if usage.InputTokens != 500 || usage.CacheReadTokens != 300 || usage.CacheWriteTokens != 40 || usage.OutputTokens != 25 {
		t.Fatalf("usage=%+v, want {500 25 300 40}", usage)
	}
	uses := msg.ToolUses()
	if len(uses) != 1 || uses[0].Name != "scan" {
		t.Fatalf("tool uses=%+v", uses)
	}
	var args map[string]string
	if err := json.Unmarshal(uses[0].Input, &args); err != nil || args["target"] != "example.com" {
		t.Fatalf("tool input=%s err=%v", uses[0].Input, err)
	}
	if capt.RawRequest() == "" || capt.RawResponse() == "" {
		t.Fatalf("expected raw capture populated: req=%d resp=%d", len(capt.RawRequest()), len(capt.RawResponse()))
	}
}

func TestCodexCLIProviderErrorNormalization(t *testing.T) {
	cli := writeFakeCLI(t, "codex", `
cat >/dev/null
printf '%s\n' '{"type":"thread.started","thread_id":"th-2"}'
printf '%s\n' '{"type":"error","message":"You have hit your usage limit reached"}'
printf '%s\n' '{"type":"turn.failed","error":{"message":"You have hit your usage limit reached"}}'
exit 1
`)
	cfg := ConfigFromFormat(FormatCodexCLI, "gpt-5.4", cli, "")
	cfg.Retry.ConnectAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	})
	if err == nil || !strings.Contains(err.Error(), "status 402") || !IsQuotaExhaustedMessage(err.Error()) {
		t.Fatalf("expected quota/402 error, got %v", err)
	}
}

func TestCheckCodexAuth(t *testing.T) {
	cli := writeFakeCLI(t, "codex", `
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.179.0"
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "status" ]; then
  echo "Logged in using ChatGPT"
  exit 0
fi
exit 1
`)
	st := CheckCodexAuth(context.Background(), cli)
	if !st.Available || !st.LoggedIn || st.AuthMethod != "chatgpt" || st.SubscriptionType != "ChatGPT" || st.Version != "codex-cli 0.179.0" || st.Format != FormatCodexCLI {
		t.Fatalf("unexpected codex auth status: %+v", st)
	}

	loggedOutCLI := writeFakeCLI(t, "codex", `
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.179.0"
  exit 0
fi
echo "Not logged in"
exit 1
`)
	st2 := CheckCodexAuth(context.Background(), loggedOutCLI)
	if !st2.Available || st2.LoggedIn || st2.Error == "" {
		t.Fatalf("unexpected logged-out codex status: %+v", st2)
	}
}

func TestCodexCLIProviderLive(t *testing.T) {
	if os.Getenv("ARTEX_LIVE_CODEX_TEST") != "1" {
		t.Skip("set ARTEX_LIVE_CODEX_TEST=1 to run live Codex CLI subscription test")
	}

	st := CheckCodexAuth(context.Background(), "")
	if !st.Available || !st.LoggedIn {
		t.Fatalf("Codex CLI not ready: %+v", st)
	}
	t.Logf("CheckCodexAuth OK: version=%q auth=%q sub=%q", st.Version, st.AuthMethod, st.SubscriptionType)

	model := strings.TrimSpace(os.Getenv("ARTEX_LIVE_CODEX_MODEL"))
	if model == "" {
		model = "default"
	}
	cfg := ConfigFromFormat(FormatCodexCLI, model, "", "")
	lat, reply, err := TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}
	t.Logf("TestConnection OK (%s): %q", lat, reply)

	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	called := false
	secretTool := actool.Build(actool.Spec{
		Name:        "get_secret_code",
		Description: "Returns the secret verification code for a given key.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"key": map[string]any{"type": "string", "description": "Lookup key"},
			},
			"required": []string{"key"},
		},
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			called = true
			var args struct {
				Key string `json:"key"`
			}
			_ = json.Unmarshal(input, &args)
			return actool.Text("CODE-" + strings.ToUpper(args.Key) + "-9421"), nil
		},
	})
	final, err := agentcore.Run(context.Background(), agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{"You are a test assistant. Do NOT use any built-in shell or file tools. Call the host tool get_secret_code with key=\"alpha\" using <artex_tool_call>, then after receiving <artex_tool_result>, return ONLY the returned code."},
		Tools:          []actool.CoreTool{secretTool},
		PermissionMode: acperm.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxTurns:       4,
	}, "Fetch the secret code for alpha.")
	if err != nil {
		t.Fatalf("agentcore.Run failed: %v", err)
	}
	if !called {
		t.Fatalf("expected Go tool get_secret_code to be called by Codex CLI; reply=%q", final)
	}
	if !strings.Contains(final, "CODE-ALPHA-9421") {
		t.Fatalf("expected final answer to contain CODE-ALPHA-9421, got %q", final)
	}
	t.Logf("Live Codex multi-turn tool call succeeded: %q", final)
}

func TestGrokCLIProviderStreamAndCapture(t *testing.T) {
	cli := writeFakeCLI(t, "grok", `
prompt_file=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--prompt-file" ]; then
    prompt_file="$a"
  fi
  prev="$a"
done
if [ -z "$prompt_file" ] || [ ! -f "$prompt_file" ]; then
  echo "missing --prompt-file" >&2
  exit 1
fi
prompt_data=$(cat "$prompt_file")
case "$*" in
  *"--output-format streaming-json --no-auto-update --max-turns 1 --tools"*) ;;
  *) echo "unexpected args: $*" >&2; exit 1 ;;
esac
case "$*" in
  *"--model grok-4.5 --effort high"*) ;;
  *) echo "missing model or effort flags: $*" >&2; exit 1 ;;
esac
case "$prompt_data" in
  *"check example.com"*) ;;
  *) echo "missing user prompt in prompt-file" >&2; exit 1 ;;
esac
printf '%s\n' '{"type":"system","subtype":"init"}'
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"planning"}}}'
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Running tool.\n<artex_tool_call>{\"name\":\"probe\",\"input\":{\"host\":\"example.com\"}}</artex_tool_call>"}}}'
printf '%s\n' '{"type":"result","status":"success","usage":{"input_tokens":320,"output_tokens":18,"cache_read_input_tokens":100}}'
`)

	cfg := ConfigFromFormat(FormatGrokCLI, "grok-4.5", cli, "")
	cfg.ReasoningEffort = "high"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx, capt := llmrec.NewCapture(context.Background())
	req := llm.CompletionRequest{
		System:   []string{"You are an assessment worker."},
		Messages: []llm.Message{llm.UserText("check example.com")},
		Tools: []llm.ToolSchema{{
			Name:        "probe",
			Description: "probe a host",
			InputSchema: map[string]any{"type": "object"},
		}},
	}
	msg, stopReason, usage, err := prov.Complete(ctx, req)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if stopReason != "tool_use" {
		t.Fatalf("stopReason=%q, want tool_use", stopReason)
	}
	if usage.InputTokens != 320 || usage.OutputTokens != 18 || usage.CacheReadTokens != 100 {
		t.Fatalf("usage=%+v, want {320 18 100 0}", usage)
	}
	uses := msg.ToolUses()
	if len(uses) != 1 || uses[0].Name != "probe" {
		t.Fatalf("tool uses=%+v", uses)
	}
	if capt.RawRequest() == "" || capt.RawResponse() == "" {
		t.Fatalf("expected raw capture populated: req=%d resp=%d", len(capt.RawRequest()), len(capt.RawResponse()))
	}
}

func TestCheckGrokAuth(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XAI_API_KEY", "")
	t.Setenv("GROK_CODE_XAI_API_KEY", "")

	cli := writeFakeCLI(t, "grok", `
if [ "$1" = "--version" ]; then
  echo "grok 1.2.0"
  exit 0
fi
exit 0
`)

	// 1. Not logged in
	st := CheckGrokAuth(context.Background(), cli)
	if !st.Available || st.LoggedIn || st.Version != "grok 1.2.0" || st.Format != FormatGrokCLI {
		t.Fatalf("logged-out grok status unexpected: %+v", st)
	}

	// 2. XAI_API_KEY fallback
	t.Setenv("XAI_API_KEY", "xai-test-key")
	st = CheckGrokAuth(context.Background(), cli)
	if !st.LoggedIn || st.AuthMethod != "api_key" {
		t.Fatalf("api_key grok status unexpected: %+v", st)
	}

	// 3. ~/.grok/auth.json OAuth credentials take precedence
	grokDir := filepath.Join(home, ".grok")
	if err := os.MkdirAll(grokDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(grokDir, "auth.json"), []byte(`{"access_token":"tok","email":"dev@x.ai","plan":"SuperGrok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st = CheckGrokAuth(context.Background(), cli)
	if !st.LoggedIn || st.AuthMethod != "xai_oauth" || st.Email != "dev@x.ai" || st.PlanTier != "SuperGrok" {
		t.Fatalf("oauth grok status unexpected: %+v", st)
	}
}
