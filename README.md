# 0trust-sase-data-secops

Workbench 4 · SASE, Data Security & SecOps SOAR — `https://new-lab.0trust.dev/sase-data-secops`.
Consolidates Legacy Lab 5 (`sase-tunnel`), Lab 6 (`secops-soar`) and Lab 7 (`data-byok`). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```bash
npm ci            # needs NODE_AUTH_TOKEN for @c2pig/* packages (or link a 0trust.dev checkout's node_modules)
npm run dev       # SPA :5187 + API :6187
npm test && npm run build
```
