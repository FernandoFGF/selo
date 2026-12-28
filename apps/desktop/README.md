# SELO desktop

Tauri 2 + React + TypeScript desktop app (macOS, Linux, Windows), scaffolded
in session S13. The visual prototype (screens with simulated data) follows
in S14; protocol logic lives in the Rust workspace crates at the repo root.

```sh
pnpm install
pnpm test          # Vitest smoke test
pnpm build         # tsc + Vite production build
pnpm tauri dev     # desktop app in development
pnpm tauri build   # release bundles (see src-tauri/tauri.conf.json)
```
