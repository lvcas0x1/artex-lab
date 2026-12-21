"use client";

// Shared LLM retry configuration controls: attempts + interval across five retry layers.
//
// Five layers from inner to outer:
//   connect (CLI launch/connect) -> empty (reserved) -> stream (safe replay window) -> breaker (pool circuit breaker) -> intent (full intent rerun).
// The first three layers travel with the endpoint and can be overridden per profile;
// the last two are process-wide and configured globally.
//
// All inputs follow "blank = unset" semantics matching backend db.RetryRule:
//   attempts:    blank/0 = built-in default | -1 = disable layer | >0 = retry count
//   interval_ms: blank/0 = built-in exponential backoff | >0 = fixed interval in ms

import * as React from "react";

import { Loader2Icon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { LLMRetryOverride, LLMRetryPolicy, LLMRetryRule } from "@/lib/types";

export const ZERO_RULE: LLMRetryRule = { attempts: 0, interval_ms: 0 };
export const ZERO_OVERRIDE: LLMRetryOverride = {
  connect: ZERO_RULE,
  empty: ZERO_RULE,
  stream: ZERO_RULE,
};
const ZERO_POLICY: LLMRetryPolicy = {
  ...ZERO_OVERRIDE,
  breaker: ZERO_RULE,
  intent: ZERO_RULE,
};

type LayerMeta = {
  title: string;
  /** Where this retry happens and what runs it */
  where: string;
  /** Concrete error conditions that enter this layer */
  trigger: string;
  /** Similar-looking errors that bypass this layer */
  skips?: string;
  desc: string;
  attemptsLabel: string;
  /** Built-in default attempts shown in placeholder */
  defAttempts: number;
  /** Built-in default interval strategy shown next to the input */
  defInterval: string;
  /** Meaning of setting attempts to -1 */
  offHint: string;
};

export const RETRY_LAYERS = {
  connect: {
    title: "CLI Launch / Connect Retry",
    where: "Local CLI · Before first output",
    trigger:
      "Transient errors during CLI startup or initial connection: network timeout / connection reset, 429 rate limits, 5xx / 529 overloaded.",
    skips:
      "Auth expired (401), subscription quota exhausted (402), and invalid parameters/model (400 / 404) are deterministic failures and surface immediately without retry.",
    desc: "Re-invokes the CLI before any output is delivered. Once streaming output has started, mid-stream disconnects are handled by outer layers.",
    attemptsLabel: "Retry attempts",
    defAttempts: 3,
    defInterval: "0.5s→1s→2s exponential (cap 8s)",
    offHint: "-1 = no retries; fail immediately",
  },
  empty: {
    title: "Empty Response Retry (Reserved)",
    where: "Reserved",
    trigger: "Not triggered separately in local CLI subscription mode; retained for policy compatibility.",
    skips: "",
    desc: "Keep default (0).",
    attemptsLabel: "Retry attempts",
    defAttempts: 2,
    defInterval: "0.5s→1s→2s exponential (cap 8s)",
    offHint: "-1 = disabled",
  },
  stream: {
    title: "Same-Provider Safe Window Retry",
    where: "ARTEX · Before output delivery",
    trigger:
      "Failures after the stream opens (HTTP 200): mid-stream disconnect, provider overload, or in-stream 429 / 5xx error events before a single token has been delivered to the caller.",
    skips:
      "Quota exhaustion (402 / insufficient_quota, handled by failover), context overflow (413 / context length, handled by compaction), and 400 / 401 / 403 / 404 / 422 deterministic rejections are never retried.",
    desc: "Replays the same request against the same profile. Because no output has been delivered yet, replay cannot duplicate model output or tool execution.",
    attemptsLabel: "Retry attempts",
    defAttempts: 2,
    defInterval: "0.5s→1s exponential (cap 4s)",
    offHint: "-1 = hand stream breaks straight to intent rerun",
  },
  breaker: {
    title: "Pool Circuit Breaker",
    where: "ARTEX · Process-wide (global)",
    trigger:
      "Trips after consecutive transient failures (429, 5xx, network errors) reach the threshold. Deterministic failures such as quota exhaustion (402), auth errors (401 / 403), or missing model (404) trip on the first failure.",
    skips: "A single successful call resets the counter, so occasional hiccups will not accumulate into a trip.",
    desc: "Tripped profiles enter cooldown and are skipped by the failover pool until cooldown expires. State is persisted across restarts.",
    attemptsLabel: "Consecutive failures to trip",
    defAttempts: 3,
    defInterval: "1min→5min→30min stepped",
    offHint: "-1 = never trip on transient errors (deterministic failures still trip)",
  },
  intent: {
    title: "Intent Rerun",
    where: "ARTEX · Process-wide (global)",
    trigger:
      "Last resort when inner layers fail: the worker exits with model_error after exhausting inner retries or breaking mid-stream after output was already delivered (where replay is unsafe).",
    skips:
      "Quota exhaustion is handled by pool failover rather than rerunning here; yields immediately without waiting for backoff if the task is paused, stopped, or wrapping up.",
    desc: "Reruns the entire intent from scratch. As the outermost layer, each rerun multiplies inner retry counts.",
    attemptsLabel: "Rerun attempts",
    defAttempts: 2,
    defInterval: "Fixed 3s",
    offHint: "-1 = do not rerun; mark the intent blocked immediately",
  },
} satisfies Record<string, LayerMeta>;

type LayerKey = keyof typeof RETRY_LAYERS;

/** Human-readable millisecond echo shown next to the numeric input. */
function humanMs(ms: number) {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${Number((ms / 1000).toFixed(2))}s`;
  return `${Number((ms / 60_000).toFixed(2))}min`;
}

/** Controlled numeric input: empty string <-> 0, keeping intermediate edits local. */
function NumField({
  id,
  value,
  onChange,
  placeholder,
  min,
}: {
  id: string;
  value: number;
  onChange: (n: number) => void;
  placeholder: string;
  min: number;
}) {
  const [text, setText] = React.useState(value === 0 ? "" : String(value));
  React.useEffect(() => {
    const incoming = value === 0 ? "" : String(value);
    setText((cur) => (Number(cur || 0) === value ? cur : incoming));
  }, [value]);
  return (
    <Input
      id={id}
      type="number"
      min={min}
      className="w-28 shrink-0"
      value={text}
      placeholder={placeholder}
      onChange={(e) => {
        setText(e.target.value);
        const n = Number(e.target.value);
        onChange(e.target.value.trim() === "" || !Number.isFinite(n) ? 0 : Math.trunc(n));
      }}
    />
  );
}

/** Two knobs for one retry layer. idPrefix keeps label htmlFor unique across instances. */
export function RetryRuleFields({
  layer,
  idPrefix,
  value,
  onChange,
  compact,
}: {
  layer: LayerKey;
  idPrefix: string;
  value: LLMRetryRule;
  onChange: (r: LLMRetryRule) => void;
  /** true = compact mode inside the profile drawer */
  compact?: boolean;
}) {
  const meta = RETRY_LAYERS[layer];
  const human = humanMs(value.interval_ms);
  return (
    <div className={compact ? "grid gap-2" : "grid gap-3 rounded-lg border p-3"}>
      <div className="grid gap-0.5">
        <div className="flex flex-wrap items-baseline gap-2">
          <Label className="text-sm">{meta.title}</Label>
          <span className="text-muted-foreground text-xs">{meta.where}</span>
        </div>
        <p className="text-muted-foreground text-xs">
          <span className="font-medium text-foreground">Triggers on</span>: {meta.trigger}
        </p>
        {!compact && meta.skips && (
          <p className="text-muted-foreground text-xs">
            <span className="font-medium text-foreground">Skips</span>: {meta.skips}
          </p>
        )}
        {!compact && <p className="text-muted-foreground text-xs">{meta.desc}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-2">
          <Label htmlFor={`${idPrefix}-${layer}-n`} className="text-muted-foreground text-xs">
            {meta.attemptsLabel}
          </Label>
          <NumField
            id={`${idPrefix}-${layer}-n`}
            min={-1}
            value={value.attempts}
            placeholder={`Default ${meta.defAttempts}`}
            onChange={(n) => onChange({ ...value, attempts: n })}
          />
        </div>
        <div className="flex items-center gap-2">
          <Label htmlFor={`${idPrefix}-${layer}-ms`} className="text-muted-foreground text-xs">
            Interval (ms)
          </Label>
          <NumField
            id={`${idPrefix}-${layer}-ms`}
            min={0}
            value={value.interval_ms}
            placeholder="Default backoff"
            onChange={(n) => onChange({ ...value, interval_ms: n })}
          />
          <span className="text-muted-foreground text-xs">{human ? `Fixed ${human}` : meta.defInterval}</span>
        </div>
      </div>
      {!compact && <p className="text-muted-foreground text-xs">Blank = default; {meta.offHint}.</p>}
    </div>
  );
}

/** Per-profile overrides for the three endpoint-scoped retry layers. */
export function ProfileRetryFields({
  value,
  onChange,
}: {
  value: LLMRetryOverride;
  onChange: (o: LLMRetryOverride) => void;
}) {
  return (
    <div className="grid gap-3 rounded-lg border p-3">
      <div className="grid gap-0.5">
        <Label className="text-sm">Retry Overrides</Label>
        <p className="text-muted-foreground text-xs">
          Applies to this profile only, overriding global defaults from &ldquo;Retry &amp; Backoff&rdquo;. Blank =
          follow global; -1 attempts = disable layer; non-zero interval replaces exponential backoff. Circuit breaker
          and intent rerun are process-wide and configured globally.
        </p>
      </div>
      {(["connect", "empty", "stream"] as const).map((k) => (
        <div key={k} className="border-t pt-3 first:border-t-0 first:pt-0">
          <RetryRuleFields
            compact
            layer={k}
            idPrefix="pf"
            value={value[k]}
            onChange={(r) => onChange({ ...value, [k]: r })}
          />
        </div>
      ))}
    </div>
  );
}

/** Global "Retry & Backoff" tab: defaults for all five layers. */
export function RetryPolicyPanel() {
  const [policy, setPolicy] = React.useState<LLMRetryPolicy>(ZERO_POLICY);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const p = await api.llmRetryPolicy();
      setPolicy({ ...ZERO_POLICY, ...p });
    } catch (e) {
      toast.error(`Failed to load retry policy: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (saving) return;
    setSaving(true);
    try {
      const saved = await api.saveLLMRetryPolicy(policy);
      setPolicy({ ...ZERO_POLICY, ...saved });
      toast.success("Saved. Takes effect immediately (in-flight calls keep their current settings).");
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  const set = (k: LayerKey) => (r: LLMRetryRule) => setPolicy((p) => ({ ...p, [k]: r }));

  if (loading) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-dashed p-10 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> Loading retry policy…
      </div>
    );
  }

  return (
    <div className="grid gap-4">
      <div className="rounded-lg border bg-muted/30 p-3 text-muted-foreground text-xs leading-relaxed">
        Failed model calls cascade through five retry layers from inner to outer:{" "}
        <span className="text-foreground">
          Connect → Empty Response → Safe Stream Window → Pool Circuit Breaker → Intent Rerun
        </span>
        . Outer layers trigger only after inner layers are exhausted, so attempts{" "}
        <span className="text-foreground">multiply</span>—maxing out every layer can burn dozens of requests on a single
        blip. Leaving all fields blank uses the built-in defaults. The first three layers can be overridden per profile.
      </div>

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {(Object.keys(RETRY_LAYERS) as LayerKey[]).map((k) => (
          <RetryRuleFields key={k} layer={k} idPrefix="gl" value={policy[k]} onChange={set(k)} />
        ))}
      </div>

      <div className="flex gap-2">
        <Button onClick={save} disabled={saving}>
          {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
          Save
        </Button>
        <Button variant="outline" onClick={() => setPolicy(ZERO_POLICY)} disabled={saving}>
          Reset All to Defaults
        </Button>
      </div>
    </div>
  );
}
