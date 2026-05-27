---
name: static-landing-migration
description: Convert framework/CMS/PHP landing pages into minimal static HTML/CSS/JS packages and audit them for webshell risk. Use when a user wants to remove Laravel, WordPress, PHP, vendor directories, storage/cache, or compromised hosting artifacts from a mostly static site; reorganize only the assets needed for a landing page; preserve evidence of malware; or create a safer deployable static bundle after an intrusion.
---

# Static Landing Migration

## Core Rules

- Treat the original project as potentially contaminated.
- Do not execute suspicious PHP, decoded payloads, `eval`, dynamic includes, or unknown framework bootstraps.
- Work from an allowlist: copy only files proven necessary for the final static page.
- Preserve evidence before cleanup recommendations: paths, hashes, modification times, and short code excerpts.
- Prefer creating a new output directory, such as `site_estatico/`, over modifying the source tree.
- The output must be organized as a clean static site, not as a preserved framework/CMS tree.
- Never publish `.env`, framework source, `vendor/`, `storage/`, `cache/`, archives, or scripts from the contaminated project.

## Workflow

1. **Inventory read-only**
   - List top-level files and directories.
   - Identify the framework/CMS from manifests and entrypoints: `artisan`, `composer.json`, `routes/`, `resources/views/`, `wp-config.php`, `wp-content/`, `package.json`, `public/`.
   - Find public entrypoints and landing page templates without running them.
   - Search for `.htaccess`, `.user.ini`, `php.ini`, handlers, and rewrite rules.

2. **Malware triage**
   - Search non-PHP assets for PHP markers: images, CSS, JS, TXT, ICO, SVG, JSON.
   - Search all non-vendor project code for webshell indicators:
     `eval`, `base64_decode`, `openssl_decrypt`, `gzinflate`, `gzuncompress`, `str_rot13`, `assert`, `preg_replace /e`, `create_function`, command execution functions, `file_put_contents`, `fwrite`, `include $_`, `require $_`, superglobals, arrays converted with `chr()`, and cookie-controlled loaders.
   - Hash high-confidence suspicious files with SHA256.
   - Treat archives such as `.zip`, `.tar`, `.gz` as untrusted if they contain suspicious artifacts.

3. **Derive the static page**
   - For Laravel/Blade, start from the routed view (`routes/web.php`) and inline includes such as navbars/sections.
   - Replace template helpers like `{{ asset('file') }}` with relative static paths.
   - Move inline CSS to `assets/css/site.css` and inline JS to `assets/js/site.js` when practical.
   - Rewrite every local HTML/CSS/JS asset reference to the organized output paths.
   - Keep external CDNs only when they were already used and the user has not asked to vendor them locally.
   - Copy only referenced clean assets with valid file signatures.

4. **Create the static package**
   - Required layout for a single landing page:
     - `index.html`
     - `assets/css/site.css`
     - `assets/js/site.js`
     - `assets/img/...`
     - `assets/fonts/...` when local icon/font files are required
     - `assets/vendor/...` only for local third-party libraries that cannot reasonably be merged
     - `.htaccess` for Apache hardening
   - Keep the package root minimal: `index.html`, `.htaccess`, `assets/`, and only additional static HTML pages that are actually needed.
   - Do not preserve source framework/CMS directory names in the output, including `wp-content/`, `wp-includes/`, `public/`, `resources/`, `storage/`, `bootstrap/`, `vendor/`, `cache/`, `plugins/`, theme directories, or hashed cache folders.
   - Flatten or regroup assets by type and purpose:
     - CSS in `assets/css/`, preferably combined into `site.css`.
     - JS in `assets/js/`, preferably combined into `site.js` after removing unsafe/runtime-only code.
     - Images, icons, and favicons in `assets/img/`; use descriptive names when practical.
     - Fonts in `assets/fonts/<family-or-library>/`.
   - If a deep original path must be kept for compatibility, document why and prefer `assets/vendor/<library>/...` over CMS/cache paths.
   - The final package must contain no PHP or framework runtime files.
   - Add an Apache `.htaccess` that sets `DirectoryIndex index.html`, disables indexes, and denies dangerous extensions (`php`, `phtml`, `phar`, scripts, archives, logs, SQL dumps).

5. **Validate**
   - Run `scripts/audit_static_site.py <output-dir>` from this skill.
   - Also inspect the page manually or with browser tooling if rendering fidelity matters.
   - Confirm all local links/assets referenced by HTML/CSS/JS exist.
   - Confirm organization explicitly: the output root must not contain source framework/CMS directories or hashed cache trees.
   - Confirm the package is deployable by uploading only the output directory contents.

## Reporting Format

When malware or contamination is involved, report:

- Executive summary.
- Indicators found.
- Critical files with path, reason, short excerpt, severity, hash, and recommendation.
- Suspicious files or areas requiring caution.
- Possible entry/persistence points.
- Quarantine recommended.
- Removal after backup.
- Hardening and deployment instructions.

## Reusable Script

Use `scripts/audit_static_site.py` to audit the final output directory. It is read-only and reports:

- prohibited extensions and sensitive filenames;
- PHP markers and common backdoor indicators;
- non-PHP files containing PHP;
- basic image signatures;
- SHA256 hashes for all files in the static package.
