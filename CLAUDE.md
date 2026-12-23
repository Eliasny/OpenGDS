# OpenGDS: notes for Claude Code

OpenGDS is an open-source OPC 10000-12 Global Discovery Server in C, built on open62541 v1.5.11 (MPL 2.0). The OpenGDS Auditor (`tools/auditor`) and the desktop frontends (`src/ui`) are in the same repository. Start with [docs/HANDOVER.md](docs/HANDOVER.md): it covers the state as of 22 Dec 2026, open items, decisions already made, and the local build and test steps.

## Rules

- **Running GitHub Actions is not permitted** (Elias, 22 Dec 2026). The workflows are disabled in the repository settings, and the files were moved to `.github/workflows-disabled/` so they can't launch. Never enable, start or re-run one. Put `[skip ci]` in every commit message. Only Elias can lift this rule.
- **Test locally before merging.** Run the full suite with clang and gcc on the rebased head, write the results in the PR, then squash-merge it by hand. One PR per piece of work.
- **Workflow files.** Moving a workflow back to `.github/workflows/`, or any other workflow change, needs Elias's explicit OK.
- **OPC UA questions.** Settle them from the specs and cite the clause (OPC 10000-x v1.05.x); the spec wins over drawings and plans. Ask Elias only product, business, legal or preference questions, and never write an assumption into code or docs instead of asking.
- **Wording.** Say "primary/standby", never "master/slave".
- **Code direction.** Code never comes into this repository from commercial downstream projects. Keep the plugin API and `src/ui/gds/ogm.h` stable.
- **No made-up values in UIs.** Leave a field out if the server doesn't hold the data.
- **open62541.** Never post to the open62541 project. Patches and texts go in `docs/upstream/`, and Elias posts them.
