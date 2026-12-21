// Mock toggle. Public env var injected at build time (NEXT_PUBLIC_ prefix is readable in the browser).
// Setting NEXT_PUBLIC_MOCK=1 on Vercel routes the entire app through mock data without a backend.
export const MOCK = process.env.NEXT_PUBLIC_MOCK === "1";
