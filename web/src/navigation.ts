import type { Page } from "./types";

export type ConsoleNavigationState = {
  page: Page;
  from?: Page;
  session?: string;
};

type HistoryState = Partial<ConsoleNavigationState> | null;

export type ConsoleNavigationTarget = {
  location: { hash: string };
  history: {
    state: unknown;
    pushState(data: unknown, unused: string, url?: string | URL | null): void;
    replaceState(data: unknown, unused: string, url?: string | URL | null): void;
  };
  addEventListener(type: "popstate", listener: () => void): void;
  removeEventListener(type: "popstate", listener: () => void): void;
};

const pages: ReadonlySet<Page> = new Set([
  "overview",
  "sessions",
  "threats",
  "policy",
  "network",
  "network-services",
  "configuration",
  "system",
]);

export function isPage(value: unknown): value is Page {
  return typeof value === "string" && pages.has(value as Page);
}

export function pageHash(page: Page, session?: string): string {
  return `#${page}${page === "threats" && session ? `?session=${encodeURIComponent(session)}` : ""}`;
}

export function readConsoleNavigation(hash: string, rawState: unknown): ConsoleNavigationState {
  const [hashPage, search = ""] = hash.replace(/^#\/?/, "").split("?", 2);
  const state = rawState && typeof rawState === "object" ? rawState as HistoryState : null;
  const page = isPage(hashPage) ? hashPage : isPage(state?.page) ? state.page : "overview";
  const from = isPage(state?.from) ? state.from : undefined;
  const session = page === "threats" ? new URLSearchParams(search).get("session") : null;
  return { page, ...(from ? { from } : {}), ...(session && /^[A-Za-z0-9-]{1,256}$/.test(session) ? { session } : {}) };
}

export function replaceConsoleNavigation(target: ConsoleNavigationTarget, entry: ConsoleNavigationState): void {
  target.history.replaceState(entry, "", pageHash(entry.page, entry.session));
}

export function pushConsoleNavigation(target: ConsoleNavigationTarget, page: Page, from?: Page, session?: string): ConsoleNavigationState {
  const entry = { page, ...(from ? { from } : {}), ...(page === "threats" && session ? { session } : {}) };
  target.history.pushState(entry, "", pageHash(page, session));
  return entry;
}

export function subscribeConsoleNavigation(
  target: ConsoleNavigationTarget,
  listener: (entry: ConsoleNavigationState) => void,
): () => void {
  const handlePopState = () => listener(readConsoleNavigation(target.location.hash, target.history.state));
  target.addEventListener("popstate", handlePopState);
  return () => target.removeEventListener("popstate", handlePopState);
}
