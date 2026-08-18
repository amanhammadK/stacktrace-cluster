# Bug Triage Agent

[![MCP](https://img.shields.io/badge/MCP-Compatible-blue)](https://modelcontextprotocol.io)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-blue)](https://www.typescriptlang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

AI-powered MCP server for automated bug report triage — severity classification, component detection, effort estimation, and next-step recommendations.

## Features

- **Severity Classification** — Automatically categorizes bugs as blocker, critical, major, minor, or trivial based on linguistic signals
- **Component Detection** — Maps bug reports to 12 components (auth, frontend, API, database, DevOps, payments, security, notifications, search, storage, performance, testing)
- **Type Detection** — Distinguishes between bugs, regressions, feature requests, and security issues
- **Effort Estimation** — Provides time estimates from trivial (<1 hour) to epic (2+ days)
- **Environment Detection** — Identifies affected platforms (Windows, macOS, Linux, iOS, Android, browsers)
- **Reproducibility Analysis** — Detects whether reproduction steps are provided
- **Smart Assignee Routing** — Suggests the appropriate team based on component analysis
- **Next Steps Generation** — Produces actionable recommendations based on severity and type
- **Dual Mode** — Works with or without an LLM; falls back to deterministic rule-based analysis

## Architecture

```
┌─────────────────────────────────────────┐
│           MCP Client (IDE/Agent)        │
└──────────────────┬──────────────────────┘
                   │ tools/call
                   ▼
┌─────────────────────────────────────────┐
│         Bug Triage MCP Server           │
│  ┌─────────────┐  ┌─────────────────┐  │
│  │  triage_bug  │  │  Deterministic  │  │
│  │   (LLM)     │  │    Engine       │  │
│  └──────┬──────┘  └────────┬────────┘  │
│         │                  │            │
│         ▼                  ▼            │
│  ┌─────────────────────────────────┐   │
│  │     Signal Extraction Layer     │   │
│  │  • Severity patterns            │   │
│  │  • Component keywords           │   │
│  │  • Type detection               │   │
│  │  • Environment extraction       │   │
│  └─────────────────────────────────┘   │
└─────────────────────────────────────────┘
```

## Installation

```bash
npm install bug-triage-agent
```

### From Source

```bash
git clone https://github.com/your-org/bug-triage-agent.git
cd bug-triage-agent
npm install
npm run build
```

## Usage

### As an MCP Server

```json
{
  "mcpServers": {
    "bug-triage": {
      "command": "node",
      "args": ["path/to/bug-triage-agent/dist/index.js"]
    }
  }
}
```

### Calling the Tool

```typescript
// Via MCP protocol
const result = await client.callTool({
  name: "triage_bug",
  arguments: {
    title: "Login page crashes on invalid email format",
    description: "When a user enters an email with special characters like + or #, the login page throws an unhandled exception and displays a white screen. Stack trace shows TypeError in validateEmail().",
    logs: "TypeError: Cannot read property 'match' of null\n    at validateEmail (auth.js:42)\n    at handleSubmit (LoginForm.tsx:87)"
  }
});
```

### Response Format

```json
{
  "status": "completed",
  "method": "deterministic",
  "result": {
    "severity": "critical",
    "component": "authentication",
    "type": "bug",
    "reproducible": false,
    "suggestedAssignee": "auth-team",
    "estimatedEffort": "Medium (4-8 hours)",
    "environment": ["Chrome"],
    "reasoning": "Severity classified as \"critical\" based on 2 signal(s): \"crashes\" → blocker; \"unhandled exception\" → blocker. Component identified as \"authentication\" from content analysis.",
    "confidence": 0.82,
    "nextSteps": [
      "Escalate immediately to on-call engineering",
      "Create incident ticket if production-impacting",
      "Reproduce the issue in development environment",
      "Check for related tickets in the last 30 days",
      "Request reproduction steps from reporter",
      "Review related files: auth.js, LoginForm.tsx"
    ]
  }
}
```

## How It Works

### Deterministic Engine (No LLM Required)

The deterministic engine uses weighted pattern matching across multiple dimensions:

1. **Severity Scoring** — Each keyword pattern carries a weight; the highest-weighted match determines severity
2. **Component Matching** — Regex patterns match against 12 known component categories
3. **Type Detection** — Priority-ordered pattern matching (security > regression > feature > bug)
4. **Effort Estimation** — Formula based on severity weight, description length, and component count

### LLM-Enhanced Mode

When an LLM endpoint is configured, the agent sends the bug report with a structured prompt and parses the JSON response for higher-accuracy classification.

## Configuration

### Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `LLM_API_KEY` | API key for LLM provider | No (enables LLM mode) |
| `LLM_MODEL` | Model to use for classification | No |
| `LLM_BASE_URL` | Custom LLM endpoint URL | No |

### Supported LLM Providers

- OpenAI (GPT-4, GPT-4o)
- Anthropic (Claude)
- Any OpenAI-compatible endpoint

## Signal Patterns

### Severity Signals

| Pattern | Severity | Weight |
|---------|----------|--------|
| `production down`, `data loss`, `security breach` | Blocker | 5.0 |
| `crash`, `segfault`, `unhandled exception` | Blocker | 5.0 |
| `security`, `vulnerability`, `CVE` | Blocker | 4.5 |
| `broken`, `not working`, `regression` | Critical | 3.5 |
| `incorrect`, `wrong`, `unexpected` | Major | 2.5 |
| `slow`, `lag`, `timeout` | Major | 2.0 |
| `cosmetic`, `typo`, `formatting` | Trivial | 0.5 |

### Component Keywords

| Component | Example Keywords |
|-----------|-----------------|
| Authentication | login, password, token, session, JWT, OAuth, SSO |
| Frontend | UI, CSS, HTML, layout, button, modal, React, Vue |
| API | endpoint, REST, GraphQL, route, controller, middleware |
| Database | SQL, PostgreSQL, Redis, migration, schema, query |
| DevOps | CI/CD, Docker, Kubernetes, Terraform, AWS, GCP |
| Payment | billing, Stripe, checkout, invoice, subscription |

## Testing

```bash
npm test
```

### Test Coverage

- Severity classification accuracy
- Component detection across all 12 categories
- Edge cases (empty input, mixed signals, multilingual text)
- LLM response parsing
- Deterministic fallback behavior

## License

MIT
