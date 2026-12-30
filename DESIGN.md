# EnvScan UI & Localization Design

## Visual Language (Warm Paper Light · Warm Charcoal Dark)

EnvScan uses an editorial, typography-led visual language inspired by warm paper documents rather than cold SaaS dashboards:

- **Light Palette (Warm Stone Paper)**:
  - Page canvas `#F6F4EE` · Card sheet `#FCFBF7` · Recessed well `#EEEBE2` · Hairline `#E3DFD3`
  - Primary ink `#191816` · Body `#4F4C45` · Muted `#847F74` · Terracotta signal `#C45A38`
- **Dark Palette (Warm Charcoal — never pure `#000` or slate-blue)**:
  - Page canvas `#1E1D1B` · Elevated sheet `#262624` · Interactive well `#31302D` · Code well `#191817` · Hairline `#3B3A36`
  - Primary parchment ink `#FAF9F5` · Body `#C7C4BA` · Muted `#96938A` · Terracotta signal `#D97757`
  - Elevation in dark mode is achieved through warmer lighter surfaces and `0.8dp` hairlines rather than heavy drop shadows.
- **Typography**:
  - `Serif` carries headlines, verdict statements, and primary metrics;
  - `Sans` handles dense check titles, filter chips, and interactive controls;
  - `Monospace` renders probe IDs, timings, and raw telemetry evidence.

## Localization & Appearance Defaults

- **Language (`LangMode.SYSTEM` by default)**:
  - Resolves dynamically against `LocalConfiguration.current` (`zh*` → Simplified Chinese, all other locales → English) and declares `android:localeConfig` (`en`, `zh-CN`) for Android 13+ per-app language settings.
  - All **191** check titles, vendor attributions, detection methods, verdict rationales, live progress phases, and JSON/clipboard exports switch languages instantaneously without re-scanning.
- **Appearance (`ThemeMode.SYSTEM` by default)**:
  - Follows `isSystemInDarkTheme()` + `values-night/themes.xml` on cold start, with live `WindowInsetsController` status/navigation bar synchronization and an in-app override menu (`Follow system` / `Light` / `Dark`).
