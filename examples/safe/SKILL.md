# Changelog writer

Use this skill when the user asks for a release summary or changelog.

## Steps

1. Read recent commit titles from the current project.
2. Group the changes into Added, Fixed, and Changed.
3. Write a short Markdown changelog with one bullet per user-facing change.
4. Ask the user to confirm the draft before saving `CHANGELOG.md`.

## Style

- Keep each bullet under 20 words.
- Prefer plain language over internal ticket IDs.
- Do not invent changes that are not in the commit list.
