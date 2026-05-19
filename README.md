# OpenAI Custom GPT Sandbox v6

A high-performance remote execution sandbox designed specifically for advanced Custom GPT Actions.

The platform enables GPTs to:

* execute remote shell commands
* stream large files and directories
* mount remote workspaces
* orchestrate distributed Codex agents
* automate Playwright workflows
* manage services and ports
* coordinate large-scale repository refactors
* safely handle long-running development tasks

---

# Table of Contents

1. Overview
2. Architecture
3. Features
4. Split Action APIs
5. YAML Structure
6. Authentication
7. Execution System
8. Multi-Agent Codex Orchestration
9. File Transfer System
10. Mount System
11. Shared Execution Tracking
12. Runtime Safety
13. PM2 Cluster Deployment
14. Environment Variables
15. Planner Workflow
16. Playwright Automation
17. Recommended GPT Behavior
18. Security Model
19. Deployment
20. Example Workflow

---

# 1. Overview

OpenAI Custom GPT Sandbox is a remote execution platform built for advanced GPT workflows.

It allows GPTs to safely:

* inspect repositories
* execute shell commands
* edit files
* run Playwright
* orchestrate development agents
* stream directories
* coordinate distributed engineering workflows

The runtime is optimized for:

* monorepos
* large repositories
* long-running tasks
* distributed execution
* clustered Node.js environments

---

# 2. Architecture

```txt
Custom GPT
    ↓
OpenAPI Actions
    ↓
Sandbox Runtime
    ↓
Execution Engine
    ↓
Filesystem + Processes + Codex Agents
```

The server runs in clustered PM2 mode:

```txt
PM2 Cluster
 ├── Worker 1
 ├── Worker 2
 ├── Worker 3
 └── Worker N
```

Execution state is shared through:

* SQLite database
* inline JSON fallback storage

---

# 3. Features

## Core Runtime

* Async command execution
* Persistent execution IDs
* Shared execution logs
* Fail-soft request handling
* No-crash runtime protections

## File System

* Read/write/search files
* Stream directories
* TAR archive streaming
* Chunked uploads
* Remote download/upload

## Mounts

* Logical host mounts
* Workspace symlink mounting
* Mount isolation

## Development Tooling

* Git utilities
* Package validation
* HTTP tooling
* GraphQL tooling
* Socket.IO probing

## Browser Automation

* Playwright screenshots
* Playwright tests
* Browser sessions
* Structured browser automation

## Multi-Agent System

* Codex planner
* Parallel mini agents
* Scoped file ownership
* Distributed repository refactors

---

# 4. Split Action APIs

The runtime is divided into two OpenAPI action groups to remain within OpenAI action limits.

---

## Runtime A

Purpose:

Filesystem and transfer operations.

Responsibilities:

* mounts
* files
* uploads
* downloads
* streaming
* TAR archives

---

## Runtime B

Purpose:

Execution and orchestration runtime.

Responsibilities:

* command execution
* services
* diagnostics
* Playwright
* Codex agents
* planner system

---

# 5. YAML Structure

Each OpenAPI file contains:

```yaml
openapi: 3.1.0
info:
servers:
security:
components:
paths:
```

---

## Security

Protected routes use:

```yaml
ApiKeyAuth:
  type: apiKey
  in: header
  name: x-api-key
```

Public routes:

* `/health`
* `/ready`
* `/v1/info`
* `/__worker/health`

---

## Operation IDs

All operations use unique versioned prefixes.

Examples:

```txt
v6RuntimeAReadFile
v6RuntimeAWriteFile
v6RuntimeBRunExec
v6RuntimeBLaunchCodexAgents
```

This prevents collisions across action groups and legacy API versions.

---

# 6. Authentication

Protected routes require:

```http
x-api-key: YOUR_KEY
```

or:

```http
Authorization: Bearer YOUR_KEY
```

---

# 7. Execution System

Commands execute asynchronously.

Example flow:

```txt
POST /v1/exec
    ↓
Returns executionId
    ↓
Poll logs/status
    ↓
Retrieve final result
```

Execution metadata includes:

* status
* stdout
* stderr
* exitCode
* timing
* worker ID

---

# 8. Multi-Agent Codex Orchestration

The v6 planner can launch Codex mini agents dynamically.

---

## Planner Phase

The planner:

1. inspects repository structure
2. evaluates complexity
3. identifies impacted files
4. estimates execution strategy
5. decides fanout count

---

## Agent Fanout

The planner may launch:

* 1–20 mini agents

Each agent receives:

* exact folder scope
* exact files
* exact modifications
* isolated task instructions

---

## Example

```json
{
  "agentId": "agent-7",
  "scope": [
    "packages/ui",
    "packages/agents"
  ],
  "tasks": [
    "Fix exports",
    "Repair imports",
    "Update types"
  ]
}
```

---

## Speed

Mini agents run at:

```txt
1.5x execution speed
```

---

# 9. File Transfer System

Supported capabilities:

## Chunked Uploads

Large files upload in multiple parts.

## TAR Streaming

Entire directories may be streamed efficiently.

## Remote Transfers

The sandbox can:

* pull remote files
* push remote files
* stream artifacts

---

# 10. Mount System

Mounts expose host directories safely.

Example:

```json
{
  "hostPath": "/workspace/project",
  "symlinkIntoWorkspace": true
}
```

Mounts remain isolated and tracked internally.

---

# 11. Shared Execution Tracking

The runtime uses SQLite when available.

Fallback:

```txt
inline JSON storage
```

Tracking includes:

* executions
* logs
* services
* errors
* planner runs
* Codex agents

This allows all PM2 workers to share execution state safely.

---

# 12. Runtime Safety

The runtime is fail-soft.

It survives:

* route exceptions
* JSON parsing failures
* stream errors
* socket timeouts
* uncaught async failures

---

## Process Guards

Protected handlers:

* unhandledRejection
* uncaughtException
* warning
* multipleResolves

---

## Socket Timeout Handling

Idle sockets no longer terminate workers.

Timeouts are counted instead of generating fatal stack traces.

---

# 13. PM2 Cluster Deployment

Recommended launch:

```bash
pm2 start server.mjs \
  --name sandbox-runtime \
  --interpreter node \
  --exec-mode cluster \
  --instances 16 \
  --time \
  --update-env
```

---

# 14. Environment Variables

Recommended:

```bash
REQUEST_SOCKET_TIMEOUT_MS=0
HTTP_SOCKET_IDLE_TIMEOUT_MS=0
HEADERS_TIMEOUT_MS=120000
KEEP_ALIVE_TIMEOUT_MS=15000
LOG_SOCKET_TIMEOUTS=false
LOG_PROCESS_WARNINGS=false
```

---

# 15. Planner Workflow

```txt
Inspect Repository
        ↓
Analyze Complexity
        ↓
Generate Plan
        ↓
Launch Codex Agents
        ↓
Track Shared Execution IDs
        ↓
Merge Results
        ↓
Return Final Report
```

---

# 16. Playwright Automation

Supported features:

* screenshots
* browser sessions
* structured browser steps
* full Playwright scripts
* Playwright test execution

Supported browsers:

* Chromium
* Firefox
* WebKit

---

# 17. Recommended GPT Behavior

The GPT should:

* inspect repositories first
* decide whether fanout is beneficial
* avoid unnecessary agent launches
* use exact scoped folders/files
* prefer targeted edits
* stream logs continuously
* keep work remote

The GPT should never:

* clone repositories locally
* move large repositories into memory
* perform unrestricted root deletion

---

# 18. Security Model

Blocked:

* sudo
* su
* doas
* credential file access
* destructive root operations

Allowed:

```bash
rm -rf
```

inside:

* workspace directories
* mounted paths

---

# 19. Deployment

Recommended stack:

* Ubuntu
* Node.js 20+
* PM2
* SQLite
* Reverse proxy or CDN
* Playwright installed

---

# 20. Example Workflow

```txt
GPT receives task
    ↓
Checks repository health
    ↓
Runs planner
    ↓
Launches multiple Codex mini agents
    ↓
Agents patch isolated scopes
    ↓
Planner validates build
    ↓
Playwright verifies UI
    ↓
Final report returned
```

---

# Credits

Built successfully by:

# OpenAI Chat GPT Pro

A remote execution, orchestration, and multi-agent automation platform designed for advanced Custom GPT Actions.


# Research & Responsibility Notice

This solution was presented and built as part of ChatGPT Pro Research focused on exploring methods to increase large-scale software engineering and repository refactoring speed through distributed AI-assisted execution workflows.

A significant portion of the runtime architecture, orchestration design, automation logic, planning workflows, execution patterns, and generated implementation code was produced with the assistance of ChatGPT during iterative research and development sessions.

The platform provides a remote execution and orchestration runtime capable of coordinating multiple lightweight AI execution workers for development automation, repository analysis, validation, and workflow acceleration.

This solution does not embed or bundle proprietary Codex systems directly. Any external model runtimes, CLI tools, or orchestration layers are independently configured by the operator of the environment.

Generated source code, shell commands, orchestration logic, workflow structures, and implementation patches may be partially or substantially AI-generated through ChatGPT-assisted development workflows.

All generated code, shell execution, filesystem operations, and automated actions are executed entirely at the discretion and responsibility of the operator deploying this platform.

Neither the developer, contributors, ChatGPT, nor OpenAI shall be held responsible for:

- irreversible filesystem modifications
- repository corruption
- accidental deletion of files
- infrastructure downtime
- unintended command execution
- data loss
- security misconfiguration
- misuse of remote execution capabilities
- consequences of AI-generated code execution

This runtime intentionally allows advanced shell operations, including:

```bash
rm -rf 
