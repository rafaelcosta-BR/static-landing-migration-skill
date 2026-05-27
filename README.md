# Static Landing Migration Skill

Codex skill for converting bloated or compromised CMS/framework landing pages into clean static HTML/CSS/JS deploy bundles.

## What It Does

This skill helps an agent safely migrate mostly static landing pages away from risky runtime stacks such as WordPress, Laravel, generic PHP projects, vendor directories, storage/cache folders, abandoned plugins, and compromised hosting artifacts.

It focuses on:

- deriving a minimal static `index.html` from a framework/CMS project;
- copying only referenced clean assets;
- reorganizing deploy output under `assets/`;
- removing PHP/framework runtime files from the deployable package;
- preserving malware evidence before cleanup recommendations;
- auditing the final static bundle for webshell risk.

## Expected Output Layout

For a single landing page, the skill aims for this structure:

```text
site_estatico/
  index.html
  .htaccess
  assets/
    css/site.css
    js/site.js
    img/
    fonts/
    vendor/
```

`assets/vendor/` should only be used when a local third-party library cannot reasonably be merged into `site.css` or `site.js`.

## Install

Clone this repository into your Codex skills directory using the skill name as the local folder name.

PowerShell:

```powershell
git clone https://github.com/rafaelcosta-BR/static-landing-migration-skill.git "$HOME\.codex\skills\static-landing-migration"
```

Bash:

```bash
git clone https://github.com/rafaelcosta-BR/static-landing-migration-skill.git ~/.codex/skills/static-landing-migration
```

If you use `CODEX_HOME`, clone into:

```text
$CODEX_HOME/skills/static-landing-migration
```

## Usage

In a workspace containing a suspect CMS/framework landing page, ask Codex:

```text
Use $static-landing-migration neste workspace.
```

The agent should inspect the source read-only, triage suspicious artifacts, create a clean static output directory, run the bundled audit script, and report what was found.

## Audit Script

The bundled script is read-only:

```bash
python scripts/audit_static_site.py path/to/static-output
```

It checks for dangerous extensions, sensitive framework files, PHP markers, common backdoor indicators, non-PHP assets containing PHP, basic image signatures, and SHA256 hashes.

## Security Scope

This skill is a migration and static deploy hardening aid. It is not a replacement for full incident response, server log analysis, credential rotation, or forensic investigation.

Do not publish recovered malware samples, customer-specific paths, credentials, production logs, or private hosting data when sharing results.
