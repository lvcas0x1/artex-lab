"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpCircleIcon } from "lucide-react";

import { api } from "@/lib/api";

/**
 * Top-bar update badge: checks once on page load and highlights a new release
 * next to the version label, linking directly to the Version & Updates card in Settings.
 *
 * The backend caches GitHub release lookups for 30 minutes, so checking on mount
 * stays well within the unauthenticated GitHub API rate limit (60 req/hr/IP).
 *
 * Failures are silently ignored here; users can inspect errors via "Check for Updates" in Settings.
 */
export function UpdateBadge() {
  const [latest, setLatest] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .checkUpdate()
      .then((r) => {
        // has_update already accounts for version comparability, so dev builds will not trigger this badge.
        if (alive && r.has_update && r.latest) setLatest(r.latest.replace(/^v(?=\d)/, ""));
      })
      .catch(() => {
        // Silent: offline environments or GitHub rate limits should not pop toasts in the header.
      });
    return () => {
      alive = false;
    };
  }, []);

  if (!latest) return null;

  return (
    <Link
      href="/system/settings"
      title={`New version ${latest} available — click to update`}
      className="inline-flex items-center gap-1.5 rounded-full bg-primary px-2.5 py-1 font-medium text-primary-foreground text-xs transition-opacity hover:opacity-90"
    >
      {/* Subtle pulse indicator to draw attention in the dense top bar. */}
      <span className="relative flex size-1.5">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary-foreground opacity-75" />
        <span className="relative inline-flex size-1.5 rounded-full bg-primary-foreground" />
      </span>
      <ArrowUpCircleIcon className="size-3.5" />
      <span className="hidden sm:inline">Update v{latest}</span>
      <span className="sm:hidden">Update</span>
    </Link>
  );
}
