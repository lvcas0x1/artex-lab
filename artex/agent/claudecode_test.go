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

func writeFakeClaudeCLI(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "claude")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestToolCallStreamParserSplitAcrossChunks(t *testing.T) {
	t.Parallel()
	p := newToolCallStreamParser()
	chunks := []string{
		"Checking target now. <artex_",
		"tool_call>\n{\"name\":\"Bash\",\"input\":{\"command\":\"id\"}}",
		"</artex_tool_call>\nSecond call:<artex_tool_call>{\"name\":\"record_fact\",\"input\":{\"summary\":\"ok\"}}</artex_tool_call>",
	}
	acc := llm.NewAccumulator()
	for _, c := range chunks {
		for _, ev := range p.Feed(c) {
			acc.Add(ev)
		}
	}
	for _, ev := range p.Flush() {
		acc.Add(ev)
	}
	if p.ToolCallCount() != 2 {
		t.Fatalf("ToolCallCount()=%d, want 2", p.ToolCallCount())
	}
	msg := acc.Message()
	uses := msg.ToolUses()
	if len(uses) != 2 {
		t.Fatalf("len(ToolUses)=%d, want 2", len(uses))
	}
	if uses[0].Name != "Bash" || string(uses[0].Input) != `{"command":"id"}` {
		t.Fatalf("first tool use = %+v", uses[0])
	}
	if uses[1].Name != "record_fact" || string(uses[1].Input) != `{"summary":"ok"}` {
		t.Fatalf("second tool use = %+v", uses[1])
	}
	if !strings.Contains(msg.Text(), "Checking target now.") {
		t.Fatalf("expected leading text preserved, got %q", msg.Text())
	}
}

func TestClaudeCodeProviderStreamAndCapture(t *testing.T) {
	cli := writeFakeClaudeCLI(t, `
cat >/dev/null
if [ -n "$ANTHROPIC_API_KEY" ]; then
  echo "ANTHROPIC_API_KEY must be stripped" >&2
  exit 1
fi
printf '%s\n' '{"type":"stream_event","event":{"type":"message_start","message":{"usage":{"input_tokens":10,"cache_creation_input_tokens":20,"cache_read_input_tokens":5,"output_tokens":0}}}}'
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"plan..."}}}'
printf '%s\n' '{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Running tool.\n<artex_tool_call>{\"name\":\"ping\",\"input\":{\"host\":\"127.0.0.1\"}}</artex_tool_call>"}}}'
printf '%s\n' '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10,"output_tokens":15}}}'
printf '%s\n' '{"type":"stream_event","event":{"type":"message_stop"}}'
printf '%s\n' '{"type":"result","is_error":false,"stop_reason":"end_turn","result":"done","usage":{"input_tokens":10,"output_tokens":15,"cache_read_input_tokens":5,"cache_creation_input_tokens":20}}'
`)
	t.Setenv("ANTHROPIC_API_KEY", "sk-should-be-stripped")

	cfg := ConfigFrom("sonnet", cli, "")
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx, capt := llmrec.NewCapture(context.Background())
	req := llm.CompletionRequest{
		System:   []string{"You are a pentest worker."},
		Messages: []llm.Message{llm.UserText("check localhost")},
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
	if usage.InputTokens != 10 || usage.OutputTokens != 15 || usage.CacheReadTokens != 5 || usage.CacheWriteTokens != 20 {
		t.Fatalf("usage=%+v, want {10 15 5 20}", usage)
	}
	uses := msg.ToolUses()
	if len(uses) != 1 || uses[0].Name != "ping" {
		t.Fatalf("tool uses=%+v", uses)
	}
	var args map[string]string
	if err := json.Unmarshal(uses[0].Input, &args); err != nil || args["host"] != "127.0.0.1" {
		t.Fatalf("tool input=%s err=%v", uses[0].Input, err)
	}
	if capt.RawRequest() == "" || capt.RawResponse() == "" {
		t.Fatalf("expected raw capture populated: req=%d resp=%d", len(capt.RawRequest()), len(capt.RawResponse()))
	}
}

func TestClaudeCodeProviderErrorNormalization(t *testing.T) {
	cli := writeFakeClaudeCLI(t, `
cat >/dev/null
printf '%s\n' '{"type":"result","is_error":true,"result":"You have hit your limit for this 5-hour window"}'
`)
	cfg := ConfigFrom("opus", cli, "")
	cfg.Retry.ConnectAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "status 402") || !IsQuotaExhaustedMessage(err.Error()) {
		t.Fatalf("expected quota/402 error, got %v", err)
	}
}

func TestCheckClaudeAuth(t *testing.T) {
	cli := writeFakeClaudeCLI(t, `
if [ "$1" = "--version" ]; then
  echo "2.1.345 (Claude Code)"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max","planTier":"max_5x","email":"user@example.com"}'
  exit 0
fi
exit 1
`)
	st := CheckClaudeAuth(context.Background(), cli)
	if !st.Available || !st.LoggedIn || st.SubscriptionType != "max" || st.Email != "user@example.com" {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestClaudeCodeProviderLiveToolCalling(t *testing.T) {
	if os.Getenv("ARTEX_LIVE_CLAUDE_TEST") != "1" {
		t.Skip("set ARTEX_LIVE_CLAUDE_TEST=1 to run live Claude Code subscription test")
	}
	cfg := ConfigFrom("haiku", "", "")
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
		SystemPrompt:   []string{"You are a test assistant. Call get_secret_code with key=\"alpha\", then return ONLY the returned code."},
		Tools:          []actool.CoreTool{secretTool},
		PermissionMode: acperm.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxTurns:       4,
	}, "Fetch the secret code for alpha.")
	if err != nil {
		t.Fatalf("agentcore.Run failed: %v", err)
	}
	if !called {
		t.Fatalf("expected Go tool get_secret_code to be called by Claude Code CLI; reply=%q", final)
	}
	if !strings.Contains(final, "CODE-ALPHA-9421") {
		t.Fatalf("expected final answer to contain CODE-ALPHA-9421, got %q", final)
	}
	t.Logf("Live multi-turn tool call succeeded: %q", final)
}
