const marketingBaseUrl =
  process.env.NEXT_PUBLIC_MARKETING_URL ??
  (process.env.NODE_ENV === "development" ? "http://localhost:3001" : undefined);

export const MARKETING_URL = marketingBaseUrl?.replace(/\/$/, "");
export const DOCS_URL =
  process.env.NEXT_PUBLIC_DOCS_URL ??
  (MARKETING_URL ? `${MARKETING_URL}/docs` : undefined);
