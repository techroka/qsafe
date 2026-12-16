# QSafe web

Skeleton for the QSafe web app: a dashboard of the cryptographic inventory and a 9-step onboarding wizard. Vite, React, TypeScript, react-router and Vitest. Styling uses the shared Techroka components from the published package [`@techroka/ui`](https://www.npmjs.com/package/@techroka/ui), pinned in `package.json`; upgrade by bumping that version. `src/styles.css` holds only what is specific to QSafe, built from the shared tokens. Fonts are bundled locally via Fontsource. Light is the default; the header toggle sets `data-theme="dark"` and remembers it in `localStorage` under `theme`.

## Requirements

Node 22 or newer and npm.

## Commands

Run these from `web/`.

| Command | What it does |
| --- | --- |
| `npm ci` | Install the pinned dependencies from `package-lock.json`. |
| `npm run dev` | Dev server at http://127.0.0.1:5173 (`vite --host 127.0.0.1`). |
| `npm test` | Run the unit tests once (`vitest run`). |
| `npm run lint` | Type-check (`tsc --noEmit`). |
| `npm run build` | Type-check, then build to `dist/`. |
| `npm run preview` | Serve the built `dist/` locally. |

## Environment variables

Set them in the shell or in a `.env.local` file (see `.env.example`). Vite reads them at start-up, so restart the dev server after changing them.

| Variable | Default | Meaning |
| --- | --- | --- |
| `VITE_QSAFE_API` | `http://127.0.0.1:8080` | Base URL of the ingest API. The dashboard calls `GET /v1/assets`, `/v1/components` and `/v1/findings`. |
| `VITE_QSAFE_MOCK` | unset | `1` (or `true`) always shows built-in sample data and never calls the API. |

If the API cannot be reached (or answers with an error), the dashboard falls back to the same sample data and shows a plain notice. The sample data is made up.

Each list endpoint may return a bare JSON array or an object with an `items` array. Item shapes are in `src/api/types.ts`; they are an assumption to keep in step with the backend contract.

## Routes

- `/` dashboard: inventory counts, assets, quantum-vulnerable and quantum-safe crypto components, findings.
- `/onboarding/:step` wizard. Steps, in order: `organisation`, `where-things-run`, `cloud`, `on-prem`, `code`, `special-systems`, `existing-tools`, `recommendation`, `install-verify`. `/onboarding` redirects to the first step.

## Layout

- `src/api/` client (`client.ts`), config from env (`config.ts`), types and sample data.
- `src/wizard/model.ts` the wizard's data model as pure TypeScript with no React: step definitions, answer types, validation, navigation (`nextStep`, `prevStep`, `canAdvance`, `resolveStep`) and `recommend(state)`.
- `src/wizard/storage.ts` saves answers to `localStorage` (key `qsafe.wizard.v1`). All access is wrapped in try/catch, so the wizard still works when storage is blocked.
- `src/wizard/*.tsx` React pieces that render forms from the model.
- `src/pages/`, `src/components/` route pages and layout.

### Wizard behaviour

- The cloud step is skipped unless "cloud" or "hybrid" is chosen; the on-prem step is skipped unless "on-prem" or "hybrid" is chosen. Hybrid means both.
- You cannot move past a step with validation errors, and the URL cannot jump ahead of the first incomplete step.
- `recommend(state)` marks only the host agent (Syft, CBOMkit-theia) as required. TLS scanning (testssl.sh), the network sensor (Zeek) and vulnerability matching (Grype) are optional. The Guardium connector is included only if Guardium is already in use.
