# NIGHTOPS AI Omega Runtime Bridge

This directory contains the Node.js ESM runtime bridge over the official Future AGI Omega packages:

- `@future-agi/omega-core@1.7.0`: `defineWorkflow`, `AgentWorkflowRunner`, `OmegaRuntime`, `ToolRegistry`, `ProviderRegistry`, `inputStep`, `toolStep`, `agentStep`, `approvalStep`, `outputStep`, `CommandSubagentRunner`, `LocalSandbox`, `createShellSubagentProfile`, `echoModel`, `screenUntrustedToolResult`.
- `@future-agi/omega-sdk@1.7.0`: `defineHarness`.
- `@future-agi/omega-memory@1.7.0`: `FileMemoryStore`, `createMemoryRecord`, `fenceUntrustedMemoryData`.

## Why This Bridge Exists

Official Future AGI Omega Python packages (`omega-client` and `omega_bridge`) are HTTP/LangGraph deployment bridges to a hosted/local `omega serve` instance. Local durable workflow graphs (`defineWorkflow` + `AgentWorkflowRunner` checkpoints), CLI subagent sandboxing (`CommandSubagentRunner` + `LocalSandbox`), and `FileMemoryStore` live in the TypeScript/Node.js `@future-agi/omega-*` packages.

## Ubuntu WSL Installation

On Ubuntu WSL (verified Node.js 22.23.5 >= 22.18.0):

```bash
cd omega_runtime
npm install --no-audit --no-fund
node nightops_workflow.mjs --inspect
```

Do not install from the `@omega/*` npm scope (held by unrelated third parties).
