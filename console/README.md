# Taintline Console

Deterministic AI agent and MCP security testing console built with Next.js, TypeScript, Tailwind CSS, Recharts, and Lucide.

## Running locally

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

When the marketing site is also running on port 3001, the sidebar links back
to the website and its documentation. For production, set
`NEXT_PUBLIC_MARKETING_URL` to the marketing-site origin. The docs link then
uses that origin plus `/docs`; set `NEXT_PUBLIC_DOCS_URL` only if docs are
hosted elsewhere.

## Live data: your real runs

Start the run history next to the console, then open (or reload) the console:

```bash
taintline serve out/ --no-open     # from the repo root; API at http://127.0.0.1:8765
```

The console reads `http://127.0.0.1:8765/api/workspace` on load. When it answers, the header shows
`LIVE WORKSPACE` and every target, assessment, finding and trend comes from your `results.json` files.
When it doesn't, the console falls back to the built-in mock workspace (`MOCK WORKSPACE`).

- Point it elsewhere with `NEXT_PUBLIC_TAINTLINE_API`. If the console runs on another origin than
  `http://localhost:3000`, start the API with `--console-origin <origin>` so the browser may read it.
- In live mode your finding status, notes and settings are kept in this browser's local storage;
  the runs themselves are read-only.
- The console doesn't start runs yet: "New Assessment" gives you the exact `taintline live-suite`
  command, and the run appears when it finishes.

## Notes

- Without `taintline serve`, runs against local mock telemetry (`MOCK WORKSPACE`).
- Shares the marketing site's self-hosted Inter, Newsreader, and JetBrains Mono fonts.
- Verify types and lint rules with:

```bash
npx tsc --noEmit && npm run lint
```
