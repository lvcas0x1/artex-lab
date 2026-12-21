// Channel field definitions and config value parsing helpers.
//
// Separated from the page because this module holds data rather than view logic:
// it describes each channel's fields, their input controls, and two-way conversion
// between form text and JSON config values. Adding a new channel only requires
// editing this file without touching the page component.
// Display names for channel kinds. Kept on the frontend since they are purely UI copy.
export const KIND_LABEL: Record<string, string> = {
  dingtalk: "DingTalk",
  feishu: "Feishu / Lark",
  wecom: "WeCom",
  webhook: "Generic Webhook",
  telegram: "Telegram",
  email: "Email",
};

// Configuration field definitions per channel kind.
//
// We intentionally keep this field table on the frontend rather than serving a
// schema from the backend: the backend only handles validation (required fields
// and formats), while the UI needs layout and control types. The only coupling
// point is secret_keys — the backend indicates which fields should render as
// password inputs, since only each channel implementation knows which values are
// credentials (e.g., the entire WeCom webhook URL is a credential, whereas for
// DingTalk only the signing secret is). Missing an entry here renders an empty
// form with a clear warning instead of failing silently.
export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
}
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = {
  dingtalk: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://oapi.dingtalk.com/robot/send?access_token=...",
    },
    {
      key: "secret",
      label: "Signing Secret",
      kind: "password",
      help: "Required if the bot uses \"Additional Signature\" security; leave empty for custom keywords or none",
    },
  ],
  feishu: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
    },
    { key: "secret", label: "Signature Secret", kind: "password", help: "Required if signature verification is enabled on the bot; otherwise leave empty" },
  ],
  wecom: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
    },
  ],
  webhook: [
    { key: "url", label: "Target URL", kind: "text", placeholder: "https://your-endpoint.example.com/hook" },
    {
      key: "method",
      label: "HTTP Method",
      kind: "select",
      options: [
        { value: "POST", label: "POST (with request body)" },
        { value: "PUT", label: "PUT (with request body)" },
        { value: "PATCH", label: "PATCH (with request body)" },
        { value: "GET", label: "GET (no request body)" },
      ],
    },
    { key: "headers", label: "Custom Headers", kind: "kv", help: "KEY=VALUE per line, e.g. Authorization=Bearer xxx" },
    {
      key: "body_template",
      label: "Body Template",
      kind: "textarea",
      help:
        "Leave empty to use the built-in default template. Variables: {{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}, " +
        "and inside range .Items: .Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel. " +
        "Use {{json .Xxx}} instead of {{.Xxx}} when interpolating strings so quotes in titles don't break JSON.",
    },
  ],
  telegram: [
    { key: "bot_token", label: "Bot Token", kind: "password", placeholder: "123456:ABC-DEF..." },
    { key: "chat_id", label: "Chat ID", kind: "text", placeholder: "-1001234567890" },
    {
      key: "base_url",
      label: "API Base URL",
      kind: "text",
      placeholder: "https://api.telegram.org",
      help: "Leave empty to use the official endpoint; set when using a self-hosted Bot API proxy",
    },
  ],
  email: [
    { key: "host", label: "SMTP Server", kind: "text", placeholder: "smtp.example.com" },
    {
      key: "port",
      label: "Port",
      kind: "number",
      placeholder: "587",
      help: "Port 587 uses STARTTLS; for port 465 enable Implicit TLS",
    },
    { key: "username", label: "Username", kind: "text" },
    { key: "password", label: "Password / App Password", kind: "password" },
    { key: "from", label: "From Address", kind: "text", placeholder: "artex@example.com" },
    { key: "to", label: "Recipients", kind: "list", help: "Separate multiple addresses with commas" },
    { key: "tls", label: "Implicit TLS", kind: "switch", help: "Enable for port 465; keep off for port 587 (uses STARTTLS automatically)" },
  ],
};

export const SEVERITY_OPTIONS = [
  { value: "", label: "Any" },
  { value: "low", label: "Low and above" },
  { value: "medium", label: "Medium and above" },
  { value: "high", label: "High and above" },
  { value: "critical", label: "Critical only" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});

// parseKV parses a textarea with one KEY=VALUE entry per line.
export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
// parseIDs parses a comma- or whitespace-separated list of numeric IDs.
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,\uff0c]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
// parseKeywords parses a newline- or comma-separated keyword list (vulnerability class names may contain spaces).
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,\uff0c]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
