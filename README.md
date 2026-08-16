# Bug Triage Agent

MCP server for AI-powered bug report triage — severity classification, component detection, effort estimation, and next steps.

## Features

- **1 tool** — `triage_bug` (classify bug reports)
- **Deterministic mode** — works without API keys using regex pattern matching
- **LLM-powered mode** — optional OpenAI integration for complex reports
- **Severity classification** — blocker, critical, major, minor, trivial
- **Component detection** — authentication, frontend, API, database, devops, payment, security, notifications, search, storage, performance, testing
- **Type detection** — bug, feature, regression, security
- **Environment detection** — Windows, macOS, Linux, Android, iOS, browsers
- **Effort estimation** — Trivial to Epic based on severity and complexity
- **Confidence scoring** — 0-1 confidence in classification
- **Next steps** — context-aware recommendations

## Install

```bash
npm install
npm run build
```

## Configure

```bash
cp .env.example .env
# Optional: Add OPENAI_API_KEY for LLM-powered mode
```

## Usage

### With Claude Desktop

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "bug-triage": {
      "command": "node",
      "args": ["/path/to/bug-triage-agent/dist/index.js"]
    }
  }
}
```

### With opencode

Add to your `opencode.json`:

```json
{
  "mcp": {
    "bug-triage": {
      "command": "node",
      "args": ["./dist/index.js"]
    }
  }
}
```

## Tools

| Tool | Description |
|------|-------------|
| `triage_bug` | Classify a bug report by severity, component, type, and effort |

## License

MIT
