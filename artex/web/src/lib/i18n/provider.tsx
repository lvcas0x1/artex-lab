"use client";

import * as React from "react";

import { translateString } from "./dictionaries";
import { DEFAULT_LOCALE, LOCALE_STORAGE_KEY, type Locale, normalizeLocale } from "./types";

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (text: string) => string;
}

const I18nContext = React.createContext<I18nContextValue>({
  locale: DEFAULT_LOCALE,
  setLocale: () => {},
  t: (text: string) => text,
});

const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "CODE", "PRE", "SVG", "TEXTAREA"]);
const TRANSLATED_ATTRS = ["placeholder", "title", "aria-label"] as const;

interface TrackedValue {
  orig: string;
  applied: string;
}

const textMemory = new WeakMap<Text, TrackedValue>();
const attrMemory = new WeakMap<Element, Record<string, TrackedValue>>();

function shouldSkipElement(el: Element | null): boolean {
  let cur: Element | null = el;
  while (cur) {
    if (SKIP_TAGS.has(cur.tagName)) return true;
    if (cur.getAttribute("data-no-i18n") === "true") return true;
    if (cur.getAttribute("contenteditable") === "true") return true;
    cur = cur.parentElement;
  }
  return false;
}

function syncTextNode(node: Text, locale: Locale) {
  const parent = node.parentElement;
  if (!parent || shouldSkipElement(parent)) return;
  const curVal = node.nodeValue ?? "";
  if (!curVal.trim()) return;

  let mem = textMemory.get(node);
  if (!mem) {
    mem = { orig: curVal, applied: curVal };
    textMemory.set(node, mem);
  } else if (curVal !== mem.applied) {
    // React updated the underlying English text; refresh the source snapshot.
    mem.orig = curVal;
    mem.applied = curVal;
  }

  const nextVal = locale === "en" ? mem.orig : translateString(mem.orig, locale);
  if (node.nodeValue !== nextVal) {
    mem.applied = nextVal;
    node.nodeValue = nextVal;
  } else {
    mem.applied = nextVal;
  }
}

function syncElementAttrs(el: Element, locale: Locale) {
  if (shouldSkipElement(el)) return;
  for (const attr of TRANSLATED_ATTRS) {
    const curVal = el.getAttribute(attr);
    if (curVal === null || !curVal.trim()) continue;
    let map = attrMemory.get(el);
    if (!map) {
      map = {};
      attrMemory.set(el, map);
    }
    let mem = map[attr];
    if (!mem) {
      mem = { orig: curVal, applied: curVal };
      map[attr] = mem;
    } else if (curVal !== mem.applied) {
      mem.orig = curVal;
      mem.applied = curVal;
    }
    const nextVal = locale === "en" ? mem.orig : translateString(mem.orig, locale);
    if (curVal !== nextVal) {
      mem.applied = nextVal;
      el.setAttribute(attr, nextVal);
    } else {
      mem.applied = nextVal;
    }
  }
}

function walkAndSync(root: Node, locale: Locale) {
  if (root.nodeType === Node.TEXT_NODE) {
    syncTextNode(root as Text, locale);
    return;
  }
  if (root.nodeType !== Node.ELEMENT_NODE && root.nodeType !== Node.DOCUMENT_FRAGMENT_NODE) return;
  if (root.nodeType === Node.ELEMENT_NODE) {
    const el = root as Element;
    if (shouldSkipElement(el)) return;
    syncElementAttrs(el, locale);
  }
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
  let cur = walker.nextNode();
  while (cur) {
    if (cur.nodeType === Node.TEXT_NODE) {
      syncTextNode(cur as Text, locale);
    } else if (cur.nodeType === Node.ELEMENT_NODE) {
      syncElementAttrs(cur as Element, locale);
    }
    cur = walker.nextNode();
  }
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = React.useState<Locale>(DEFAULT_LOCALE);
  const localeRef = React.useRef<Locale>(DEFAULT_LOCALE);

  React.useEffect(() => {
    try {
      const saved = normalizeLocale(window.localStorage.getItem(LOCALE_STORAGE_KEY));
      localeRef.current = saved;
      setLocaleState(saved);
    } catch {
      // Ignore storage errors (private mode, etc.)
    }
  }, []);

  const setLocale = React.useCallback((next: Locale) => {
    const norm = normalizeLocale(next);
    localeRef.current = norm;
    setLocaleState(norm);
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, norm);
    } catch {
      // Ignore storage errors
    }
  }, []);

  React.useEffect(() => {
    localeRef.current = locale;
    document.documentElement.lang = locale === "ja" ? "ja" : locale === "zh" ? "zh-CN" : "en";
    if (!document.body) return;

    walkAndSync(document.body, locale);

    const observer = new MutationObserver((mutations) => {
      const activeLocale = localeRef.current;
      if (activeLocale === "en") return;
      for (const m of mutations) {
        if (m.type === "characterData" && m.target.nodeType === Node.TEXT_NODE) {
          syncTextNode(m.target as Text, activeLocale);
        } else if (m.type === "attributes" && m.target.nodeType === Node.ELEMENT_NODE) {
          syncElementAttrs(m.target as Element, activeLocale);
        } else if (m.type === "childList") {
          for (const added of m.addedNodes) {
            walkAndSync(added, activeLocale);
          }
        }
      }
    });

    observer.observe(document.body, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: [...TRANSLATED_ATTRS],
    });

    return () => observer.disconnect();
  }, [locale]);

  const t = React.useCallback((text: string) => translateString(text, locale), [locale]);

  const value = React.useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  return React.useContext(I18nContext);
}
