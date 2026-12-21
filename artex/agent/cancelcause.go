package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "Task paused by user",
		"The user paused the task via the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively cancelled; in-flight intents are returned to the frontier (open) and will be re-claimed and run from the beginning when resumed.")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Task paused by orchestrator agent",
		"The orchestrator agent called pause_task to pause this task. This Planner/Worker run was actively cancelled; in-flight intents are returned to the frontier (open) and will re-execute when resumed.")
	AbortTaskDeleted = cause("task_deleted", "Task deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled all running Planner, Worker, and Main Agent sessions for this task, and results from this run will be discarded.")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored paused task state",
		"The backend restored the task's paused state from the database on startup. This run was cancelled; under normal operation no agents are running during recovery.")
	AbortGoalMet = cause("goal_met", "Planner determined the task goal is met",
		"The planner determined the task goal was met and marked the task done, then cancelled remaining running Workers; those intents are marked stopped rather than failed.")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Task timeout drain period expired",
		"After the task reached its timeout, the engine waited for running Workers to wrap up gracefully, but the 90-second drain grace period expired and a hard cancel was issued; intents are marked exhausted while facts and assets already recorded during wrap-up are preserved.")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Intent terminated by planner",
		"The planner called kill_work to terminate this intent, typically because the direction went off-track or is no longer worth pursuing; the intent is marked stopped and will not be re-claimed automatically.")
	AbortWorkPausedByUser = cause("work_paused_by_user", "Worker intent paused by user",
		"The user paused the running Worker. This run was cancelled and the intent transitioned to paused; all recorded intents, facts, findings, and activities are preserved, and it will restart from the beginning when resumed.")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "Worker intent deleted by user",
		"The user deleted the running Worker. This run was cancelled; once the Worker exits its write section, the server processes the intent according to the chosen deletion mode — soft delete only marks it deleted while keeping all outputs, whereas hard delete cascades to remove the intent and downstream nodes supported solely by it.")
	AbortWorkFinished = cause("work_finished", "Worker finished and released context",
		"The Worker finished normally and the engine released its context in detachWork. This is not an interruption; if it appears in an interruption message, a race occurred between cancellation and completion.")
	AbortPausedRaceGuard = cause("paused_race_guard", "Refused run while task is paused",
		"While the task is paused, the engine refuses to issue a new execution context to prevent a race between claim and pause from launching a Worker; the claimed intent is returned to the frontier.")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this conversation turn",
		"The user clicked stop to abort the current Main Agent or Chat Agent turn. Recorded activities are preserved and you can continue sending follow-up messages.")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task pause aborted Main Agent chat",
		"When the user paused the task, the active Main Agent conversation was cancelled as well. Recorded activities are preserved; this turn will not be replayed automatically when the task resumes.")
	AbortChatTurnFinished = cause("chat_turn_finished", "Chat turn finished and released context",
		"This conversation turn finished normally and the server is releasing its context. This is not an interruption; if it appears in an interruption message, a race occurred between cancellation and completion.")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"The backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running agents are cancelled; any leftover running intents will be reset to open and re-executed after restart.")
	AbortRunHardTimeout = cause("run_hard_timeout", "Per-run hard timeout backstop triggered",
		"This run exceeded its soft wall-clock budget plus grace period, indicating a model request or tool call hung without returning and prevented normal turn-boundary wrap-up. Inspect the last unreturned tool call before interruption.")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context deadline exceeded",
			"Upstream context reached its deadline without a named cause attached via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Cancelled without a named cause",
			"Upstream context was cancelled without a named cause attached via context.WithCancelCause; register a cause in agent/cancelcause.go and wire it at the cancellation site.", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
