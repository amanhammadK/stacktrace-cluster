// @ts-nocheck
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { processItem } from "./triage.js";

const server = new Server(
  { name: "bug-triage-agent", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

server.setRequestHandler("tools/list", async () => ({
  tools: [
    {
      name: "triage_bug",
      description: "Classify a bug report by severity, component, type, and effort. Returns structured triage with reasoning and next steps.",
      inputSchema: {
        type: "object",
        properties: {
          title: { type: "string", description: "Bug report title" },
          description: { type: "string", description: "Detailed bug description" },
          logs: { type: "string", description: "Optional error logs or stack traces" },
        },
        required: ["title", "description"],
      },
    },
  ],
}));

server.setRequestHandler("tools/call", async (req) => {
  const { name, arguments: args } = req.params;

  if (name === "triage_bug") {
    const { title, description, logs } = args as { title: string; description: string; logs?: string };
    const input = `${title}\n\n${description}`;
    const result = await processItem(input, { title, description, logs });
    return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
  }

  throw new Error(`Unknown tool: ${name}`);
});

export { server };
