"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  CheckCircle2Icon,
  Loader2Icon,
  PlugZapIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  StarIcon,
  TerminalIcon,
  Trash2Icon,
  XCircleIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type {
  AllCLIStatus,
  CLIAuthStatus,
  LLMFormat,
  LLMPoolMember,
  LLMPoolStatus,
  LLMProfile,
  LLMRetryOverride,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { ProfileRetryFields, RetryPolicyPanel, ZERO_OVERRIDE } from "./_components/retry";

const NONE = "none";
const fromStore = (v?: string) => (v ? v : NONE);
const toStore = (v: string) => (v === NONE ? "" : v);

interface ProviderMeta {
  format: LLMFormat;
  statusKey: keyof AllCLIStatus;
  label: string;
  shortLabel: string;
  badgeClass: string;
  binary: string;
  envVar: string;
  defaultModel: string;
  presets: string[];
  modelPlaceholder: string;
  modelHint: string;
  namePlaceholder: string;
  cliPlaceholder: string;
  installCmd: string;
  loginCmd: string;
}

const PROVIDERS: Record<LLMFormat, ProviderMeta> = {
  "claude-code": {
    format: "claude-code",
    statusKey: "claude",
    label: "Claude Code CLI",
    shortLabel: "Claude Code",
    badgeClass: "border-orange-500/40 text-orange-600 dark:text-orange-400",
    binary: "claude",
    envVar: "ARTEX_CLAUDE_BIN",
    defaultModel: "sonnet",
    presets: [
      "sonnet",
      "opus",
      "haiku",
      "claude-sonnet-4-6",
      "claude-opus-4-7",
      "claude-opus-4-6",
      "claude-haiku-4-5",
    ],
    modelPlaceholder: "sonnet / opus / haiku / claude-sonnet-4-6",
    modelHint: "Passed directly to `claude --model`. Supports aliases (sonnet / opus / haiku) or full model IDs.",
    namePlaceholder: "e.g. Claude Opus Deep Analysis / Claude Sonnet Default",
    cliPlaceholder: "Auto-detect (e.g. /opt/homebrew/bin/claude)",
    installCmd: "npm install -g @anthropic-ai/claude-code",
    loginCmd: "claude login",
  },
  "gemini-cli": {
    format: "gemini-cli",
    statusKey: "gemini",
    label: "Gemini CLI",
    shortLabel: "Gemini CLI",
    badgeClass: "border-blue-500/40 text-blue-600 dark:text-blue-400",
    binary: "gemini",
    envVar: "ARTEX_GEMINI_BIN",
    defaultModel: "gemini-2.5-pro",
    presets: ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-3-pro-preview", "gemini-3-flash-preview", "auto"],
    modelPlaceholder: "gemini-2.5-pro / gemini-2.5-flash / auto",
    modelHint: "Passed directly to `gemini --model`. Use `auto` to let Gemini CLI pick the model.",
    namePlaceholder: "e.g. Gemini 2.5 Pro / Gemini Flash Fast",
    cliPlaceholder: "Auto-detect (e.g. /opt/homebrew/bin/gemini)",
    installCmd: "npm install -g @google/gemini-cli",
    loginCmd: "gemini (sign in with Google)",
  },
  "codex-cli": {
    format: "codex-cli",
    statusKey: "codex",
    label: "Codex CLI",
    shortLabel: "Codex CLI",
    badgeClass: "border-emerald-500/40 text-emerald-600 dark:text-emerald-400",
    binary: "codex",
    envVar: "ARTEX_CODEX_BIN",
    defaultModel: "gpt-5.4",
    presets: ["gpt-5.4", "gpt-5.3-codex", "gpt-5.2-codex", "o3", "o4-mini"],
    modelPlaceholder: "gpt-5.4 / gpt-5.3-codex / o3",
    modelHint: "Passed directly to `codex --model`. Uses your local Codex CLI subscription login.",
    namePlaceholder: "e.g. Codex GPT-5.4 / Codex o3 Reasoning",
    cliPlaceholder: "Auto-detect (e.g. /opt/homebrew/bin/codex)",
    installCmd: "npm install -g @openai/codex",
    loginCmd: "codex login",
  },
  "grok-cli": {
    format: "grok-cli",
    statusKey: "grok",
    label: "Grok Build CLI",
    shortLabel: "Grok Build",
    badgeClass: "border-violet-500/40 text-violet-600 dark:text-violet-400",
    binary: "grok",
    envVar: "ARTEX_GROK_BIN",
    defaultModel: "grok-4.5",
    presets: ["grok-4.5", "grok-4.20", "grok-4", "grok-code-fast-1", "auto"],
    modelPlaceholder: "grok-4.5 / grok-4.20 / grok-code-fast-1",
    modelHint: "Passed directly to `grok --model`. Uses your local Grok Build CLI login (`~/.grok/auth.json`) or XAI_API_KEY.",
    namePlaceholder: "e.g. Grok 4.5 Deep / Grok Code Fast",
    cliPlaceholder: "Auto-detect (e.g. ~/.local/bin/grok)",
    installCmd: "curl -fsSL https://grok.com/install.sh | sh",
    loginCmd: "grok login",
  },
};

const PROVIDER_LIST: ProviderMeta[] = [
  PROVIDERS["claude-code"],
  PROVIDERS["gemini-cli"],
  PROVIDERS["codex-cli"],
  PROVIDERS["grok-cli"],
];

const ALL_PRESETS = new Set(PROVIDER_LIST.flatMap((p) => p.presets));

function normalizeFormat(fmt?: string): LLMFormat {
  if (fmt === "gemini-cli" || fmt === "codex-cli" || fmt === "grok-cli" || fmt === "claude-code") return fmt;
  return "claude-code";
}

const THINKING_TYPES: { value: string; label: string }[] = [
  { value: NONE, label: "CLI Default" },
  { value: "disabled", label: "Disabled" },
  { value: "enabled", label: "Enabled" },
];

const EFFORT_LEVELS: { value: string; label: string }[] = [
  { value: NONE, label: "CLI Default" },
  { value: "low", label: "low" },
  { value: "medium", label: "medium" },
  { value: "high", label: "high" },
  { value: "xhigh", label: "xhigh" },
  { value: "max", label: "max" },
];

function cooldownText(secs: number) {
  if (secs <= 0) return "";
  if (secs < 60) return `${secs}s`;
  return `${Math.ceil(secs / 60)}min`;
}

type Health = { label: string; cls: string; hint?: string };
function healthOf(_p: LLMProfile, m?: LLMPoolMember): Health {
  if (m?.state === "tripped") {
    return {
      label: m.cooldown_secs > 0 ? `Tripped · ${cooldownText(m.cooldown_secs)}` : "Tripped",
      cls: "border-destructive/50 text-destructive",
      hint: m.last_error,
    };
  }
  if (m?.state === "degraded") {
    return {
      label: `Degraded · ${m.fails} fails`,
      cls: "border-amber-500/50 text-amber-600 dark:text-amber-400",
      hint: m.last_error,
    };
  }
  return { label: "Healthy", cls: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400" };
}

// ─────────────────────────────────────────────────────────────────────────────
// Local CLI Subscription Status Overview (3-card grid)
// ─────────────────────────────────────────────────────────────────────────────

function CLIStatusCard({
  provider,
  status,
  loading,
}: {
  provider: ProviderMeta;
  status: CLIAuthStatus | null;
  loading: boolean;
}) {
  const ready = Boolean(status?.available && status?.logged_in);
  const installedNotLoggedIn = Boolean(status?.available && !status?.logged_in);

  return (
    <Card
      className={cn(
        "gap-0 py-3",
        ready
          ? "border-emerald-500/30 bg-emerald-500/5"
          : installedNotLoggedIn
            ? "border-amber-500/40 bg-amber-500/5"
            : "border-border/70 bg-muted/20",
      )}
    >
      <CardContent className="flex flex-col gap-2 px-4">
        <div className="flex items-start justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            {ready ? (
              <CheckCircle2Icon className="size-4 shrink-0 text-emerald-500" />
            ) : installedNotLoggedIn ? (
              <AlertCircleIcon className="size-4 shrink-0 text-amber-500" />
            ) : (
              <XCircleIcon className="size-4 shrink-0 text-muted-foreground" />
            )}
            <span className="truncate font-medium text-sm">{provider.label}</span>
          </div>

          {loading && !status ? (
            <Badge variant="outline" className="shrink-0">
              Checking…
            </Badge>
          ) : ready ? (
            <Badge
              variant="outline"
              className="shrink-0 border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
            >
              Connected
            </Badge>
          ) : installedNotLoggedIn ? (
            <Badge variant="outline" className="shrink-0 border-amber-500/50 text-amber-600 dark:text-amber-400">
              Not Logged In
            </Badge>
          ) : (
            <Badge variant="outline" className="shrink-0 border-destructive/50 text-destructive">
              Not Installed
            </Badge>
          )}
        </div>

        {(status?.subscription_type || status?.plan_tier || status?.auth_method) && (
          <div className="flex flex-wrap items-center gap-1.5">
            {status.subscription_type && (
              <Badge variant="secondary" className="text-[11px] uppercase">
                {status.subscription_type}
                {status.plan_tier ? ` · ${status.plan_tier}` : ""}
              </Badge>
            )}
            {!status.subscription_type && status.plan_tier && (
              <Badge variant="secondary" className="text-[11px] uppercase">
                {status.plan_tier}
              </Badge>
            )}
            {status.auth_method && (
              <Badge variant="outline" className="text-[11px]">
                {status.auth_method}
              </Badge>
            )}
          </div>
        )}

        {ready ? (
          <div className="grid gap-0.5 text-muted-foreground text-xs">
            {status?.email && <span className="truncate">Account: {status.email}</span>}
            {status?.org_name && <span className="truncate">Org: {status.org_name}</span>}
            {status?.version && <span className="truncate font-mono">Version: {status.version}</span>}
            {status?.cli_path && (
              <span className="inline-flex items-center gap-1 truncate font-mono" title={status.cli_path}>
                <TerminalIcon className="size-3 shrink-0" />
                <span className="truncate">{status.cli_path}</span>
              </span>
            )}
          </div>
        ) : installedNotLoggedIn ? (
          <div className="grid gap-1 text-muted-foreground text-xs">
            {status?.version && <span className="truncate font-mono">Version: {status.version}</span>}
            {status?.cli_path && (
              <span className="inline-flex items-center gap-1 truncate font-mono" title={status.cli_path}>
                <TerminalIcon className="size-3 shrink-0" />
                <span className="truncate">{status.cli_path}</span>
              </span>
            )}
            <p className="leading-relaxed">
              Run <code className="rounded bg-muted px-1 py-0.5 font-mono text-foreground">{provider.loginCmd}</code> on
              the ARTEX host to authenticate.
            </p>
            {status?.error && (
              <p className="truncate font-mono text-[11px] text-amber-600 dark:text-amber-400" title={status.error}>
                {status.error}
              </p>
            )}
          </div>
        ) : (
          <div className="grid gap-1 text-muted-foreground text-xs">
            <p className="leading-relaxed">
              Install:{" "}
              <code className="rounded bg-muted px-1 py-0.5 font-mono text-foreground">{provider.installCmd}</code>
            </p>
            <p className="leading-relaxed">
              Login: <code className="rounded bg-muted px-1 py-0.5 font-mono text-foreground">{provider.loginCmd}</code>
            </p>
            {status?.error && (
              <p className="truncate font-mono text-[11px]" title={status.error}>
                {status.error}
              </p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function CLIStatusOverview({
  status,
  loading,
  onRefresh,
}: {
  status: AllCLIStatus | null;
  loading: boolean;
  onRefresh: () => void;
}) {
  return (
    <div className="grid gap-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-medium text-sm">Local CLI Subscription Status</h2>
          <p className="text-muted-foreground text-xs">
            ARTEX invokes local CLI binaries using your host subscription logins—no API keys required.
          </p>
        </div>
        <Button size="sm" variant="outline" onClick={onRefresh} disabled={loading}>
          {loading ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
          Refresh Status
        </Button>
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {PROVIDER_LIST.map((provider) => (
          <CLIStatusCard
            key={provider.format}
            provider={provider}
            status={status ? status[provider.statusKey] : null}
            loading={loading}
          />
        ))}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Failover Pool Drawer
// ─────────────────────────────────────────────────────────────────────────────

function PoolSheet({
  open,
  onOpenChange,
  pool,
  onReload,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  pool: LLMPoolStatus | null;
  onReload: () => Promise<void>;
}) {
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open || !pool?.enabled || !pool.chain.some((m) => m.state !== "ok")) return;
    const t = setInterval(() => void onReload(), 10_000);
    return () => clearInterval(t);
  }, [open, pool, onReload]);

  async function toggle(patch: { llm_pool_enabled?: boolean; llm_pool_bind_fallback?: boolean }) {
    if (busy) return;
    setBusy(true);
    try {
      await api.setSettings(patch);
      await onReload();
      if (patch.llm_pool_enabled !== undefined) {
        toast.success(patch.llm_pool_enabled ? "LLM failover enabled" : "LLM failover disabled");
      } else {
        toast.success("Fallback setting updated");
      }
    } catch (e) {
      toast.error(`Failed to update setting: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function recover(id?: string) {
    try {
      await api.resetLLMPool(id);
      await onReload();
      toast.success(id ? "Profile recovered" : "All profiles recovered");
    } catch (e) {
      toast.error(`Recovery failed: ${(e as Error).message}`);
    }
  }

  const enabled = pool?.enabled ?? false;
  const chain = pool?.chain ?? [];
  const inChain = chain.filter((m) => m.active || !m.excluded);
  const tripped = chain.filter((m) => m.state === "tripped");

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            <ZapIcon className="size-4" /> Model Pool &amp; Failover
          </SheetTitle>
          <SheetDescription>
            When enabled, agents <b>without an explicit model binding</b> automatically fail over to the next profile if
            the current CLI profile is unavailable due to quota limits, rate limits, or overload (for example, failing
            over from Claude Opus to Sonnet, Gemini CLI, or Codex CLI).
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-6">
          <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
            <div className="grid gap-0.5">
              <Label className="text-sm">Enable Failover Pool</Label>
              <p className="text-muted-foreground text-xs">
                Off by default. When disabled, only the active profile is used and failures are returned directly.
              </p>
            </div>
            <Switch
              checked={enabled}
              disabled={busy}
              onCheckedChange={(v) => void toggle({ llm_pool_enabled: v })}
              aria-label="Enable LLM failover pool"
            />
          </div>

          {enabled && (
            <>
              <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
                <div className="grid gap-0.5">
                  <Label className="text-sm">Fall back when bound profile fails</Label>
                  <p className="text-muted-foreground text-xs">
                    Off by default: agents or tasks bound to a specific profile use it exclusively. When enabled, a
                    bound profile failure falls back to the pool chain below.
                  </p>
                </div>
                <Switch
                  checked={pool?.bind_fallback ?? false}
                  disabled={busy}
                  onCheckedChange={(v) => void toggle({ llm_pool_bind_fallback: v })}
                  aria-label="Fall back when bound profile fails"
                />
              </div>

              <Separator />

              <div className="grid gap-2">
                <div className="flex items-center justify-between">
                  <Label className="text-sm">Failover Order</Label>
                  {tripped.length > 0 && (
                    <Button size="sm" variant="ghost" onClick={() => void recover()}>
                      <RotateCcwIcon /> Recover All
                    </Button>
                  )}
                </div>
                {inChain.length < 2 && (
                  <p className="text-muted-foreground text-xs">
                    Only {inChain.length} eligible profile(s) available—failover requires at least 2 profiles in the pool.
                  </p>
                )}
                {chain.map((m) => {
                  const excluded = m.excluded && !m.active;
                  const order = excluded ? null : inChain.findIndex((x) => x.profile_id === m.profile_id) + 1;
                  const prov = PROVIDERS[normalizeFormat(m.format)];
                  return (
                    <div
                      key={m.profile_id}
                      className={cn(
                        "grid gap-1 rounded-lg border p-2.5 text-sm",
                        excluded && "opacity-55",
                        m.state === "tripped" && "border-destructive/40",
                      )}
                    >
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="w-5 shrink-0 text-center font-mono text-muted-foreground text-xs">
                          {order ?? "—"}
                        </span>
                        <span className="font-medium">{m.name}</span>
                        <Badge variant="outline" className={cn("text-[11px]", prov.badgeClass)}>
                          {prov.shortLabel}
                        </Badge>
                        {m.active && (
                          <Badge variant="outline" className="border-amber-400/50 text-amber-500">
                            Active
                          </Badge>
                        )}
                        {excluded && <Badge variant="outline">Excluded</Badge>}
                        <div className="ml-auto flex items-center gap-2">
                          {m.state === "tripped" && m.cooldown_secs > 0 && (
                            <span className="text-muted-foreground text-xs">
                              Cooldown {cooldownText(m.cooldown_secs)}
                            </span>
                          )}
                          {m.state === "degraded" && (
                            <span className="text-muted-foreground text-xs">{m.fails} consecutive fails</span>
                          )}
                          {m.state !== "ok" && (
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-7"
                              aria-label="Recover now"
                              title="Recover now: clear circuit breaker and retry on the next call"
                              onClick={() => void recover(m.profile_id)}
                            >
                              <RotateCcwIcon className="size-3.5" />
                            </Button>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 pl-7 text-muted-foreground text-xs">
                        <code className="truncate font-mono">{m.model}</code>
                        {!m.active && <span>Priority {m.priority}</span>}
                      </div>
                      {m.last_error && (
                        <p className="truncate pl-7 font-mono text-muted-foreground text-xs" title={m.last_error}>
                          {m.last_error}
                        </p>
                      )}
                    </div>
                  );
                })}
                {chain.length === 0 && (
                  <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
                    No profiles configured
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-dashed p-3 text-muted-foreground text-xs leading-relaxed">
                The active profile is always first in line; remaining profiles are ordered by descending priority.
                Failing profiles enter cooldown (60s → 5min → 30min), are skipped while cooling down, and automatically
                resume once recovered.
              </div>
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// LLM Profile Editor Drawer (Add / Edit)
// ─────────────────────────────────────────────────────────────────────────────

function ProfileSheet({
  profile,
  open,
  onOpenChange,
  onSaved,
}: {
  profile: LLMProfile | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSaved: (id: string) => void;
}) {
  const isNew = !profile;
  const [name, setName] = React.useState("");
  const [format, setFormat] = React.useState<LLMFormat>("claude-code");
  const [model, setModel] = React.useState(PROVIDERS["claude-code"].defaultModel);
  const [cliPath, setCliPath] = React.useState("");
  const [proxy, setProxy] = React.useState("");
  const [rps, setRps] = React.useState("0");
  const [rpm, setRpm] = React.useState("0");
  const [cw, setCw] = React.useState("0");
  const [thinkingType, setThinkingType] = React.useState(NONE);
  const [effort, setEffort] = React.useState(NONE);
  const [priority, setPriority] = React.useState("0");
  const [poolExclude, setPoolExclude] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true);
  const [maxTokens, setMaxTokens] = React.useState("0");
  const [retry, setRetry] = React.useState<LLMRetryOverride>(ZERO_OVERRIDE);
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [remoteModels, setRemoteModels] = React.useState<string[]>([]);
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [modelsOpen, setModelsOpen] = React.useState(false);

  const provider = PROVIDERS[format];

  React.useEffect(() => {
    if (!open) return;
    const fmt = normalizeFormat(profile?.format);
    setName(profile?.name ?? "");
    setFormat(fmt);
    setModel(profile?.model ?? PROVIDERS[fmt].defaultModel);
    setCliPath(profile?.cli_path ?? "");
    setProxy(profile?.proxy ?? "");
    setRps(String(profile?.rate_per_second ?? 0));
    setRpm(String(profile?.rate_per_minute ?? 0));
    setCw(String(profile?.context_window_k ?? 0));
    setThinkingType(fromStore(profile?.thinking_type));
    setEffort(fromStore(profile?.reasoning_effort));
    setPriority(String(profile?.priority ?? 0));
    setPoolExclude(profile?.pool_exclude ?? false);
    setStreaming(profile?.streaming ?? true);
    setMaxTokens(String(profile?.max_tokens ?? 0));
    setRetry(profile?.retry ?? ZERO_OVERRIDE);
    setRemoteModels([]);
    setModelsOpen(false);
  }, [open, profile]);

  const handleFormatChange = (nextRaw: string) => {
    const next = normalizeFormat(nextRaw);
    setFormat(next);
    setRemoteModels([]);
    setModelsOpen(false);
    // Automatically switch default model if empty or still set to a preset from another provider.
    if (!model.trim() || ALL_PRESETS.has(model.trim())) {
      setModel(PROVIDERS[next].defaultModel);
    }
  };

  const presetModels = React.useMemo(() => {
    const merged = new Set<string>(provider.presets);
    for (const m of remoteModels) merged.add(m);
    return Array.from(merged);
  }, [provider.presets, remoteModels]);

  const profileId = profile ? Number(profile.id) : undefined;

  async function loadModels() {
    if (loadingModels) return;
    setLoadingModels(true);
    try {
      const r = await api.fetchLLMModels(format);
      if (r.ok && r.models && r.models.length > 0) {
        setRemoteModels(r.models);
      }
      setModelsOpen(true);
    } catch {
      // Fallback to local presets cleanly so the picker always works.
      setModelsOpen(true);
    } finally {
      setLoadingModels(false);
    }
  }

  async function testConnection() {
    if (testing) return;
    setTesting(true);
    try {
      const r = await api.testLLM(
        model.trim() || provider.defaultModel,
        cliPath.trim(),
        proxy.trim(),
        toStore(thinkingType),
        toStore(effort),
        profileId,
        streaming,
        format,
      );
      if (r.ok) {
        toast.success(`${provider.label} connected · ${r.latency_ms ?? "?"}ms · ${r.model ?? model}`, {
          description: r.reply ? `Reply: ${r.reply}` : undefined,
        });
      } else {
        toast.error(`Connection failed: ${r.error ?? "Unknown error"}`);
      }
    } catch (e) {
      toast.error(`Test error: ${(e as Error).message}`);
    } finally {
      setTesting(false);
    }
  }

  async function save() {
    if (!name.trim() || !model.trim()) {
      toast.error("Please enter both a profile name and model");
      return;
    }
    if (saving) return;
    setSaving(true);
    try {
      const { id } = await api.saveLLMProfile({
        ...(profile ? { id: Number(profile.id) } : {}),
        name: name.trim(),
        format,
        model: model.trim(),
        cli_path: cliPath.trim(),
        proxy: proxy.trim(),
        rate_per_second: Number(rps) || 0,
        rate_per_minute: Number(rpm) || 0,
        context_window_k: Number(cw) || 0,
        thinking_type: toStore(thinkingType),
        reasoning_effort: toStore(effort),
        priority: Number(priority) || 0,
        pool_exclude: poolExclude,
        streaming,
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        retry,
      });
      if (isNew) {
        toast.success(`Created: ${name.trim()} (click "Set Active" on the card to use as default)`);
      } else {
        toast.success(profile?.is_default ? "Saved. Active profile takes effect immediately." : "Saved");
      }
      onSaved(String(id));
      onOpenChange(false);
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="flex flex-col gap-0 p-0 data-[side=right]:min-w-[420px] data-[side=right]:sm:max-w-xl"
      >
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            {isNew ? "New LLM Profile" : `Edit: ${profile?.name}`}
            {profile?.is_default && (
              <Badge variant="outline" className="border-amber-400/50 text-amber-500">
                Active
              </Badge>
            )}
          </SheetTitle>
          <SheetDescription>
            {isNew
              ? "Configure a local CLI subscription profile (Claude Code, Gemini CLI, or Codex CLI)—no API key required. Click Set Active on the card to make it the default."
              : "Update fields and click Save. Changes to the active profile apply immediately to all agents."}
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          <div className="grid gap-2">
            <Label htmlFor="p-format">Provider (Format)</Label>
            <Select value={format} onValueChange={handleFormatChange}>
              <SelectTrigger id="p-format">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PROVIDER_LIST.map((p) => (
                  <SelectItem key={p.format} value={p.format}>
                    <span className="flex items-center gap-2">
                      <span>{p.label}</span>
                      <code className="font-mono text-muted-foreground text-xs">({p.format})</code>
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-name">Profile Name</Label>
            <Input
              id="p-name"
              placeholder={provider.namePlaceholder}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-model">Model (Alias or Full ID)</Label>
            <div className="flex gap-2">
              <Input
                id="p-model"
                className="font-mono"
                placeholder={provider.modelPlaceholder}
                value={model}
                onChange={(e) => setModel(e.target.value)}
              />
              <Popover open={modelsOpen} onOpenChange={setModelsOpen} modal>
                <PopoverTrigger asChild>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon"
                    className="shrink-0"
                    disabled={loadingModels}
                    onClick={loadModels}
                    title={`Browse ${provider.label} model presets`}
                  >
                    {loadingModels ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
                  </Button>
                </PopoverTrigger>
                <PopoverContent className="max-h-72 w-72 gap-0 overflow-y-auto overscroll-contain p-1" align="end">
                  {presetModels.map((m) => (
                    <button
                      key={m}
                      type="button"
                      className={cn(
                        "w-full shrink-0 rounded-md px-2 py-1.5 text-left font-mono text-xs hover:bg-accent hover:text-accent-foreground",
                        model === m && "bg-accent font-medium text-accent-foreground",
                      )}
                      onClick={() => {
                        setModel(m);
                        setModelsOpen(false);
                      }}
                    >
                      {m}
                    </button>
                  ))}
                </PopoverContent>
              </Popover>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {provider.presets.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setModel(preset)}
                  className={cn(
                    "rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors hover:bg-accent hover:text-accent-foreground",
                    model === preset
                      ? "border-primary bg-primary/10 text-foreground"
                      : "border-border text-muted-foreground",
                  )}
                >
                  {preset}
                </button>
              ))}
            </div>
            <p className="text-muted-foreground text-xs">{provider.modelHint}</p>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-cli-path">{provider.label} Binary Path (Optional)</Label>
            <Input
              id="p-cli-path"
              className="font-mono"
              placeholder={provider.cliPlaceholder}
              value={cliPath}
              onChange={(e) => setCliPath(e.target.value)}
            />
            <p className="text-muted-foreground text-xs">
              Leave blank to auto-detect <code className="font-mono">{provider.binary}</code> from{" "}
              <code className="font-mono">{provider.envVar}</code>, <code className="font-mono">PATH</code>, and common
              install directories.
            </p>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="p-proxy">Outbound Proxy (Optional)</Label>
            <Input
              id="p-proxy"
              className="font-mono"
              placeholder="socks5://user:pass@127.0.0.1:1080 · http://127.0.0.1:8080"
              value={proxy}
              onChange={(e) => setProxy(e.target.value)}
            />
            <p className="text-muted-foreground text-xs">
              Injected as <code className="font-mono">HTTPS_PROXY</code> / <code className="font-mono">ALL_PROXY</code>{" "}
              for the {provider.label} subprocess only (http/https/socks5). Leave empty for direct connection.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="grid gap-2">
              <Label htmlFor="p-rps">Max Req / Sec</Label>
              <Input id="p-rps" type="number" min={0} value={rps} onChange={(e) => setRps(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="p-rpm">Max Req / Min</Label>
              <Input id="p-rpm" type="number" min={0} value={rpm} onChange={(e) => setRpm(e.target.value)} />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="p-cw">Context Window (K)</Label>
              <Input
                id="p-cw"
                type="number"
                min={0}
                max={1000}
                value={cw}
                onChange={(e) => setCw(e.target.value)}
                placeholder="200"
              />
            </div>
          </div>
          <p className="-mt-2 text-muted-foreground text-xs">
            Rate limit 0 = unlimited, shared across all agents. Context window in K (thousands of tokens); 0 = default
            200K, max 1000 (1M).
          </p>

          <div className="grid gap-3 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-4">
              <div className="grid gap-0.5">
                <Label htmlFor="p-priority" className="text-sm">
                  Failover Priority
                </Label>
                <p className="text-muted-foreground text-xs">
                  Higher numbers are tried first. The active profile is always first regardless of priority.
                </p>
              </div>
              <Input
                id="p-priority"
                type="number"
                className="w-24 shrink-0"
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
              />
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Exclude from Failover Pool</Label>
                <p className="text-muted-foreground text-xs">
                  When enabled, this profile will not be used as a failover target (can still be explicitly bound to an
                  agent or task).
                </p>
              </div>
              <Switch checked={poolExclude} onCheckedChange={setPoolExclude} aria-label="Exclude from failover pool" />
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Streaming Output</Label>
                <p className="text-muted-foreground text-xs">
                  Enabled (default) streams reasoning and text in real time; disabled waits for the complete response.
                </p>
              </div>
              <Switch checked={streaming} onCheckedChange={setStreaming} aria-label="Streaming output" />
            </div>
          </div>

          <div className="grid gap-3 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-4">
              <div className="grid gap-0.5">
                <Label htmlFor="p-max-tokens" className="text-sm">
                  Output Limit (Max Tokens)
                </Label>
                <p className="text-muted-foreground text-xs">
                  Limits output tokens per response when supported by the CLI (e.g.{" "}
                  <code className="font-mono">CLAUDE_CODE_MAX_OUTPUT_TOKENS</code>). 0 = CLI default.
                </p>
              </div>
              <Input
                id="p-max-tokens"
                type="number"
                min={0}
                className="w-28 shrink-0"
                value={maxTokens}
                onChange={(e) => setMaxTokens(e.target.value)}
                placeholder="0"
              />
            </div>
          </div>

          <div className="grid gap-3 rounded-lg border p-3">
            <div className="flex items-center justify-between gap-4">
              <div className="grid gap-0.5">
                <Label className="text-sm">Extended Thinking</Label>
                <p className="text-muted-foreground text-xs">
                  CLI Default = model default; Disabled = sets <code className="font-mono">MAX_THINKING_TOKENS=0</code>{" "}
                  to skip extended thinking where supported.
                </p>
              </div>
              <Select value={thinkingType} onValueChange={setThinkingType}>
                <SelectTrigger className="w-32 shrink-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {THINKING_TYPES.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Reasoning Effort (--effort)</Label>
                <p className="text-muted-foreground text-xs">
                  Forwarded to the CLI reasoning effort option (low / medium / high / xhigh / max) where supported.
                </p>
              </div>
              <Select value={effort} onValueChange={setEffort}>
                <SelectTrigger className="w-32 shrink-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {EFFORT_LEVELS.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <ProfileRetryFields value={retry} onChange={setRetry} />
        </div>

        <div className="flex gap-2 border-t px-4 py-3">
          <Button variant="outline" onClick={testConnection} disabled={testing}>
            {testing ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
            {testing ? "Testing…" : "Test Connection"}
          </Button>
          <Button onClick={save} disabled={saving} className="flex-1">
            {saving && <Loader2Icon className="animate-spin" />}
            {!saving && (isNew ? <PlusIcon /> : <SaveIcon />)}
            {isNew ? "Create" : "Save"}
          </Button>
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ─────────────────────────────────────────────────────────────────────────────

export default function LLMPage() {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [cliStatus, setCliStatus] = React.useState<AllCLIStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(false);
  const [poolOpen, setPoolOpen] = React.useState(false);
  const [editOpen, setEditOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<LLMProfile | null>(null);

  const openEditor = React.useCallback((p: LLMProfile | null) => {
    setEditing(p);
    setEditOpen(true);
  }, []);

  const loadCliStatus = React.useCallback(async () => {
    setLoadingStatus(true);
    try {
      setCliStatus(await api.cliStatus());
    } catch {
      /* ignore */
    } finally {
      setLoadingStatus(false);
    }
  }, []);

  const loadPool = React.useCallback(async () => {
    try {
      setPool(await api.llmPool());
    } catch {
      /* ignore */
    }
  }, []);

  const load = React.useCallback(async () => {
    try {
      setProfiles(await api.llmProfiles());
    } catch {
      /* ignore */
    }
    await loadPool();
  }, [loadPool]);

  React.useEffect(() => {
    void load();
    void loadCliStatus();
  }, [load, loadCliStatus]);

  const health = React.useMemo(() => {
    const m = new Map<string, LLMPoolMember>();
    for (const c of pool?.chain ?? []) m.set(c.profile_id, c);
    return m;
  }, [pool]);

  async function activate(id: string, name: string) {
    try {
      await api.activateLLMProfile(id);
      toast.success(`Activated: ${name}`);
      await load();
    } catch (e) {
      toast.error(`Activation failed: ${(e as Error).message}`);
    }
  }

  async function remove(p: LLMProfile) {
    if (p.is_default) {
      toast.error("Cannot delete the currently active profile");
      return;
    }
    try {
      await api.deleteLLMProfile(p.id);
      toast.success(`Deleted: ${p.name}`);
      await load();
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    }
  }

  const poolOn = pool?.enabled ?? false;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">LLM Providers</h1>
          <p className="text-muted-foreground text-sm">
            Drive all agents via local CLI subscriptions (Claude Code, Gemini CLI, Codex CLI). Click a card to edit; the
            starred profile is active.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setPoolOpen(true)}>
            <ZapIcon /> Failover Pool
            {poolOn && (
              <Badge variant="outline" className="ml-1 border-emerald-500/50 text-emerald-600 dark:text-emerald-400">
                Enabled
              </Badge>
            )}
          </Button>
          <Button size="sm" variant="outline" onClick={() => openEditor(null)}>
            <PlusIcon /> New Profile
          </Button>
        </div>
      </div>

      <CLIStatusOverview status={cliStatus} loading={loadingStatus} onRefresh={() => void loadCliStatus()} />

      <Tabs defaultValue="profiles" className="flex-1">
        <TabsList>
          <TabsTrigger value="profiles">LLM Profiles</TabsTrigger>
          <TabsTrigger value="retry">Retry &amp; Backoff</TabsTrigger>
        </TabsList>

        <TabsContent value="profiles" className="mt-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {profiles.map((p) => {
              const h = healthOf(p, health.get(p.id));
              const prov = PROVIDERS[normalizeFormat(p.format)];
              return (
                // biome-ignore lint/a11y/useSemanticElements: Card contains interactive buttons; native <button> would cause nested buttons.
                <Card
                  key={p.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => openEditor(p)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openEditor(p);
                    }
                  }}
                  className={cn(
                    "cursor-pointer gap-0 py-4 outline-none transition-colors hover:border-foreground/30",
                    p.is_default && "border-amber-400/50 bg-amber-400/5",
                  )}
                >
                  <CardContent className="grid gap-2 px-4">
                    <div className="flex items-start gap-2">
                      <StarIcon
                        className={cn(
                          "mt-0.5 size-4 shrink-0",
                          p.is_default ? "fill-amber-400 text-amber-400" : "text-muted-foreground",
                        )}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-sm">{p.name}</span>
                          <Badge variant="outline" className={prov.badgeClass}>
                            {prov.shortLabel}
                          </Badge>
                          <Badge variant="outline" className={cn("ml-auto", h.cls)} title={h.hint}>
                            {h.label}
                          </Badge>
                        </div>
                        <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">{p.model}</code>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6 text-muted-foreground text-xs">
                      <span>
                        {p.rate_per_second}/s · {p.rate_per_minute}/min
                      </span>
                      {p.cli_path && <span className="truncate font-mono">CLI {p.cli_path}</span>}
                      {p.proxy && <span className="truncate">Proxy {p.proxy}</span>}
                      {p.reasoning_effort && <span>effort {p.reasoning_effort}</span>}
                      {poolOn &&
                        !p.is_default &&
                        (p.pool_exclude ? <span>Excluded</span> : <span>Priority {p.priority ?? 0}</span>)}
                    </div>

                    <div className="mt-1 flex gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1"
                        disabled={p.is_default}
                        onClick={(e) => {
                          e.stopPropagation();
                          void activate(p.id, p.name);
                        }}
                      >
                        {p.is_default ? "Active" : "Set Active"}
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label="Delete profile"
                        onClick={(e) => {
                          e.stopPropagation();
                          void remove(p);
                        }}
                      >
                        <Trash2Icon className="text-destructive" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
            {profiles.length === 0 && (
              <div className="col-span-full rounded-lg border border-dashed p-10 text-center text-muted-foreground text-sm">
                No LLM profiles configured yet. Click &ldquo;New Profile&rdquo; in the top-right to add a Claude Code,
                Gemini CLI, or Codex CLI profile.
              </div>
            )}
          </div>
        </TabsContent>

        <TabsContent value="retry" className="mt-4">
          <RetryPolicyPanel />
        </TabsContent>
      </Tabs>

      <ProfileSheet profile={editing} open={editOpen} onOpenChange={setEditOpen} onSaved={() => void load()} />
      <PoolSheet open={poolOpen} onOpenChange={setPoolOpen} pool={pool} onReload={loadPool} />
    </div>
  );
}
