export type Locale = "en" | "ja" | "zh";

export const DEFAULT_LOCALE: Locale = "en";
export const LOCALE_STORAGE_KEY = "artex_locale";

export interface LocaleOption {
  value: Locale;
  label: string;
  shortLabel: string;
}

export const LOCALE_OPTIONS: readonly LocaleOption[] = [
  { value: "en", label: "English", shortLabel: "EN" },
  { value: "ja", label: "日本語", shortLabel: "JA" },
  { value: "zh", label: "中文", shortLabel: "ZH" },
] as const;

export function normalizeLocale(raw?: string | null): Locale {
  if (raw === "ja" || raw === "zh" || raw === "en") return raw;
  return DEFAULT_LOCALE;
}
