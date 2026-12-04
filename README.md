# claude-plugins

Claude Code mods, published as a plugin marketplace.

## Install

Add the marketplace once per machine:

```
claude plugin marketplace add quorumless/claude-plugins
```

Then install only the mods you want on that machine:

```
claude plugin install <plugin>@quorumless-plugins
```

Syncing the marketplace enables nothing. A mod runs only where you install it. Disable one without uninstalling with `claude plugin disable <plugin>`.

## Plugins

| Plugin | What it does |
|--------|--------------|
| `agent-status` | Background agents above the prompt and in an `/bg-agents` pane: runtime, last response, last call |
| `cc-status` | Status line: model, context usage circle (green <50%, yellow <75%, red above) with window size, secret-guard lock. Expects `secret-guard` to be installed |
| `secret-guard` | Masks secrets in prompts, subagent messages and tool output, including values from `.env` files in the working directory (even a bare `echo $TOKEN`); restores them only when a tool runs; asks before a commit that leaks them; `/secret` copies one to the clipboard, `/secret forget` or `/secret allow` clears a false positive, `/secret keep` masks a real one everywhere (these three only run when you type them) |
| `open-questions` | Claude registers each question it asks you with a stable id (Q1, Q2…) and options; `/q` shows or hides a pane where you pick an option, type your own answer, ignore, postpone or ask for an explanation; your choices go into the prompt box for you to send; the pane closes when nothing is left; a Stop check makes Claude register questions it asked without an id. Questions, answers and explanations are kept on this machine only, in the plugin's store, for the last 200 sessions |

## Development

`secret-guard` has a self-test: `node plugins/secret-guard/hooks/redact.ts` prints `redact: ok`. Hook behaviour is covered by `claude plugin test plugins/secret-guard`.
