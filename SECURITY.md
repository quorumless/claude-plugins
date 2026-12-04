# Security

## Reporting a vulnerability

Report it privately through [GitHub's private vulnerability reporting](https://github.com/quorumless/claude-plugins/security/advisories/new), not in a public issue.

## What these plugins can do

Each plugin runs code inside your Claude Code session with that session's permissions: it can read the conversation, add to the system prompt and hook tool calls. Read a plugin's `hooks/` before you install it, and install only the ones you need.
