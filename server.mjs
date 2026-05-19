#!/usr/bin/env node

/**
 * Connecting Matrix Direct Node Sandbox v5.2.8
 *
 * Dependency-free Node.js HTTP API for Custom GPT Actions.
 * v5.2.8 keeps v5.2 cross-worker execution tracking, rm -rf policy, large-file
 * transfer, stream, tar, mount, helper routes, quiet socket timeout cleanup, and
 * fail-soft/no-crash guards. GET /v1/info is now a safe public discovery
 * endpoint: unauthenticated calls get sanitized metadata; authenticated calls
 * get full config details. All file, exec, mount, and transfer routes remain
 * protected by x-api-key unless ALLOW_NO_API_KEY=true.
 */

import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import net from "node:net";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { pipeline } from "node:stream/promises";
import { once } from "node:events";
import { Readable, Transform } from "node:stream";

loadEnvFile();

const SERVICE = "cm-direct-node-sandbox";
const APP_DIR = path.dirname(fileURLToPath(import.meta.url));
const VERSION = "5.2.8";
const CONFIG = loadConfig();
const PROCESS_OWNER = {
  hostname: os.hostname(),
  pid: process.pid,
  workerId: CONFIG.workerId,
};
const state = {
  executions: new Map(),
  mounts: new Map(),
  transfers: new Map(),
  executionStore: null,
  startupErrors: [],
  serverErrors: [],
  requestErrorCount: 0,
  processFaultCount: 0,
  lastError: null,
  lastProcessFault: null,
  socketTimeoutCount: 0,
  lastSocketTimeout: null,
  warningCount: 0,
  lastWarning: null,
  serverStartedAt: new Date().toISOString(),
};
const executionPersistQueues = new Map();

installProcessErrorGuards();
await safeStartupStep("initialize_workspace", initializeWorkspace, null);
state.executionStore = await safeStartupStep(
  "create_execution_store",
  createExecutionStore,
  createEmergencyExecutionStore,
);
await safeStartupStep(
  "register_boot_mounts",
  async () => registerBootMounts(),
  null,
);

const server = http.createServer(async (req, res) => {
  const requestId = crypto.randomUUID();
  req.on("error", (error) =>
    logServerError("request_stream_error", error, { requestId }),
  );
  res.on("error", (error) =>
    logServerError("response_stream_error", error, { requestId }),
  );
  res.setHeader("x-request-id", requestId);
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader(
    "access-control-allow-headers",
    "content-type, authorization, x-api-key, range",
  );
  res.setHeader(
    "access-control-allow-methods",
    "GET,POST,PUT,PATCH,DELETE,OPTIONS",
  );

  if (req.method === "OPTIONS") {
    sendEmpty(res, 204);
    return;
  }

  const started = Date.now();
  try {
    const url = new URL(
      req.url ?? "/",
      `http://${req.headers.host ?? "localhost"}`,
    );
    logRequest({
      requestId,
      method: req.method,
      pathname: url.pathname,
      query: oneLineQuery(url),
    });

    const authorized = isAuthorized(req);

    if (isPublicHealthRoute(url.pathname, req.method)) {
      sendJson(res, 200, { ok: true, data: healthData() });
      return;
    }

    if (isPublicDiscoveryRoute(url.pathname, req.method)) {
      await routeRequest(req, res, url, { authorized, publicRoute: true });
      return;
    }

    if (!authorized) {
      sendJson(res, 401, {
        ok: false,
        error: {
          code: "UNAUTHORIZED",
          message: "Missing or invalid x-api-key.",
          details: { header: "x-api-key", bearerAuthorizationSupported: true },
        },
      });
      return;
    }

    await routeRequest(req, res, url, { authorized: true, publicRoute: false });
  } catch (error) {
    state.requestErrorCount += 1;
    logServerError("request_error", error, {
      requestId,
      method: req.method,
      url: req.url,
      continuing: true,
    });
    try {
      if (!res.headersSent) sendError(res, error.statusCode || 500, error);
      else safeEndResponse(res, error);
    } catch (sendErrorFailure) {
      logServerError("request_error_response_failed", sendErrorFailure, {
        requestId,
        originalError: normalizeError(error),
      });
      safeEndResponse(res, sendErrorFailure);
    }
  } finally {
    const durationMs = Date.now() - started;
    logRequest({
      requestId,
      event: "request_complete",
      method: req.method,
      url: req.url,
      durationMs,
    });
  }
});

server.on("clientError", (error, socket) => {
  logServerError("client_error", error);
  try {
    if (socket?.writable)
      socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    else socket?.destroy?.();
  } catch (socketError) {
    logServerError("client_error_socket_cleanup", socketError);
  }
});
server.on("error", (error) =>
  logServerError("server_error", error, {
    host: CONFIG.host,
    port: CONFIG.port,
    continuing: true,
  }),
);
server.on("timeout", handleHttpSocketTimeout);
configureHttpTimeouts(server);

try {
  server.listen(CONFIG.port, CONFIG.host, () => {
    console.log(
      stringifySafe({
        ok: true,
        event: "server_started",
        service: SERVICE,
        version: VERSION,
        url: `http://${CONFIG.host}:${CONFIG.port}`,
        workspace: CONFIG.workspaceRoot,
        allowAllHostPaths: CONFIG.allowAllHostPaths,
        rmRfAllowed: true,
        executionStore: executionStoreInfo(),
        worker: PROCESS_OWNER,
        mounts: [...state.mounts.values()],
      }),
    );
  });
} catch (error) {
  logServerError("server_listen_throw", error, {
    host: CONFIG.host,
    port: CONFIG.port,
    continuing: true,
  });
}

function loadEnvFile(envPath = ".env") {
  try {
    const envContent = fs.readFileSync(envPath, "utf8");
    for (const line of envContent.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eqIndex = trimmed.indexOf("=");
      if (eqIndex === -1) continue;
      const key = trimmed.slice(0, eqIndex).trim();
      const value = trimmed
        .slice(eqIndex + 1)
        .trim()
        .replace(/^["']|["']$/g, "");
      if (key && !Object.prototype.hasOwnProperty.call(process.env, key))
        process.env[key] = value;
    }
  } catch (error) {
    if (error?.code !== "ENOENT")
      console.warn(`Warning: failed to load .env file: ${error.message}`);
  }
}

function loadConfig() {
  const workspaceRoot = path.resolve(
    expandHome(
      process.env.SANDBOX_WORKSPACE || process.env.WORKSPACE || "/workspace",
    ),
  );
  const mountAllowlist = (process.env.MOUNT_ALLOWLIST || workspaceRoot)
    .split(",")
    .map((x) => path.resolve(expandHome(x.trim())))
    .filter(Boolean);
  return {
    host: process.env.HOST || "0.0.0.0",
    port: Number(process.env.PORT || 7001),
    publicBaseUrl: process.env.PUBLIC_BASE_URL || "",
    apiKey: process.env.SANDBOX_API_KEY || "",
    allowNoApiKey: process.env.ALLOW_NO_API_KEY === "true",
    publicWorkerHealth: process.env.PUBLIC_WORKER_HEALTH !== "false",
    publicInfo:
      process.env.PUBLIC_INFO !== "false" &&
      process.env.PUBLIC_INFO_ROUTE !== "false",
    workerId:
      process.env.WORKER_ID ||
      process.env.NODE_UNIQUE_ID ||
      process.env.NODE_APP_INSTANCE ||
      process.env.pm_id ||
      `${os.hostname()}-${process.pid}`,
    workspaceRoot,
    allowAllHostPaths: process.env.ALLOW_ALL_HOST_PATHS === "true",
    disableCommandBlocklist:
      process.env.SANDBOX_DISABLE_COMMAND_BLOCKLIST === "true",
    defaultTimeoutSeconds: Number(
      process.env.COMMAND_DEFAULT_TIMEOUT_SECONDS || 300,
    ),
    maxTimeoutSeconds: Number(process.env.COMMAND_MAX_TIMEOUT_SECONDS || 7200),
    maxLogChunksPerExecution: Number(
      process.env.MAX_LOG_CHUNKS_PER_EXECUTION || 10000,
    ),
    maxJsonBodyBytes: Number(
      process.env.MAX_JSON_BODY_BYTES || 50 * 1024 * 1024,
    ),
    maxReadFileBytes: Number(
      process.env.MAX_READ_FILE_BYTES || 5 * 1024 * 1024,
    ),
    defaultChunkSizeBytes: Number(
      process.env.DEFAULT_CHUNK_SIZE_BYTES || 8 * 1024 * 1024,
    ),
    maxStreamBytes: Number(
      process.env.MAX_STREAM_BYTES || 10 * 1024 * 1024 * 1024,
    ),
    executionStoreMode: String(
      process.env.SANDBOX_EXECUTION_STORE ||
        process.env.EXECUTION_DB_MODE ||
        "auto",
    ).toLowerCase(),
    executionDbDir: path.resolve(
      expandHome(
        process.env.SANDBOX_EXECUTION_DIR ||
          process.env.EXECUTION_DB_DIR ||
          path.join(workspaceRoot, ".sandbox", "db"),
      ),
    ),
    executionDbPath: path.resolve(
      expandHome(
        process.env.SANDBOX_EXECUTION_DB ||
          process.env.EXECUTION_DB_PATH ||
          path.join(workspaceRoot, ".sandbox", "db", "executions.sqlite"),
      ),
    ),
    errorLogPath: path.resolve(
      expandHome(
        process.env.SANDBOX_ERROR_LOG_PATH ||
          path.join(workspaceRoot, ".sandbox", "server-errors.ndjson"),
      ),
    ),
    maxServerErrors: Number(process.env.MAX_SERVER_ERRORS || 1000),
    requestSocketTimeoutMs: numberFromEnv("REQUEST_SOCKET_TIMEOUT_MS", 0),
    httpSocketIdleTimeoutMs: numberFromEnv(
      "HTTP_SOCKET_IDLE_TIMEOUT_MS",
      numberFromEnv("SOCKET_TIMEOUT_MS", 0),
    ),
    headersTimeoutMs: numberFromEnv("HEADERS_TIMEOUT_MS", 120000),
    keepAliveTimeoutMs: numberFromEnv("KEEP_ALIVE_TIMEOUT_MS", 15000),
    logSocketTimeouts: process.env.LOG_SOCKET_TIMEOUTS === "true",
    logProcessWarnings: process.env.LOG_PROCESS_WARNINGS === "true",
    maxExecutionRecordsList: Number(
      process.env.MAX_EXECUTION_RECORDS_LIST || 200,
    ),
    mountAllowlist,
  };
}

async function initializeWorkspace() {
  await fsp.mkdir(CONFIG.workspaceRoot, { recursive: true });
  await fsp.mkdir(path.join(CONFIG.workspaceRoot, ".sandbox", "logs"), {
    recursive: true,
  });
  await fsp.mkdir(path.join(CONFIG.workspaceRoot, ".sandbox", "tmp"), {
    recursive: true,
  });
  await fsp.mkdir(path.join(CONFIG.workspaceRoot, ".sandbox", "mounts"), {
    recursive: true,
  });
  await fsp.mkdir(path.join(CONFIG.executionDbDir, "executions"), {
    recursive: true,
  });
  await fsp.mkdir(path.dirname(CONFIG.executionDbPath), { recursive: true });
  await fsp.mkdir(path.dirname(CONFIG.errorLogPath), { recursive: true });
  await fsp.mkdir(path.join(CONFIG.workspaceRoot, "artifacts"), {
    recursive: true,
  });
  if (!CONFIG.apiKey && !CONFIG.allowNoApiKey) {
    console.warn(
      "Warning: SANDBOX_API_KEY is not set. Protected routes will return 401.",
    );
  }
}

async function safeStartupStep(name, fn, fallbackValue) {
  try {
    return await fn();
  } catch (error) {
    const normalized = normalizeError(error);
    state.startupErrors.push({
      step: name,
      code: normalized.code,
      message: normalized.message,
      timestamp: new Date().toISOString(),
    });
    const hasFallback = fallbackValue !== null && fallbackValue !== undefined;
    logServerError(`${name}_failed`, error, { fallback: hasFallback });
    if (!hasFallback) return fallbackValue;
    try {
      return typeof fallbackValue === "function"
        ? await fallbackValue(error)
        : fallbackValue;
    } catch (fallbackError) {
      logServerError(`${name}_fallback_failed`, fallbackError, {
        continuing: true,
      });
      return null;
    }
  }
}

function createEmergencyExecutionStore() {
  try {
    const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), "cm-sandbox-exec-"));
    const recordsDir = path.join(baseDir, "executions");
    const eventsPath = path.join(baseDir, "execution-events.ndjson");
    fs.mkdirSync(recordsDir, { recursive: true });
    fs.writeFileSync(eventsPath, "", { flag: "a" });
    return {
      driver: "emergency-inline-json",
      crossWorker: false,
      recordsDir,
      eventsPath,
      sqlite: null,
      createdAt: new Date().toISOString(),
    };
  } catch (error) {
    try {
      console.error(
        JSON.stringify({
          event: "emergency_execution_store_failed",
          error: String(error?.message || error),
        }),
      );
    } catch {}
    return {
      driver: "emergency-memory",
      crossWorker: false,
      recordsDir: os.tmpdir(),
      eventsPath: path.join(
        os.tmpdir(),
        `cm-sandbox-execution-events-${process.pid}.ndjson`,
      ),
      sqlite: null,
      createdAt: new Date().toISOString(),
    };
  }
}

function registerBootMounts() {
  const mounts = process.env.SANDBOX_MOUNTS || "";
  for (const pair of mounts
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean)) {
    const separator = pair.includes("=") ? "=" : ":";
    const index = pair.indexOf(separator);
    if (index <= 0) continue;
    const name = pair.slice(0, index).trim();
    const rawPath = pair.slice(index + 1).trim();
    const hostPath = path.resolve(expandHome(rawPath));
    if (!isHostPathAllowed(hostPath)) continue;
    const mountId = safeMountName(name);
    state.mounts.set(mountId, {
      mountId,
      name: mountId,
      hostPath,
      createdAt: new Date().toISOString(),
      boot: true,
    });
    ensureMountSymlink(mountId, hostPath).catch(() => {});
  }
}

async function routeRequest(req, res, url, context = {}) {
  const { pathname } = url;

  if (req.method === "GET" && pathname === "/v1/info")
    return handleInfo(res, context);
  if (req.method === "GET" && pathname === "/v1/errors")
    return handleListServerErrors(req, res, url);
  if (req.method === "GET" && pathname === "/openapi.yaml")
    return sendStaticYaml(res, path.join(APP_DIR, "openapi.v5.yaml"));
  if (req.method === "GET" && pathname === "/custom-gpt-prompt.md")
    return sendStaticText(
      res,
      path.join(APP_DIR, "custom-gpt-instructions.v5.txt"),
    );

  if (pathname === "/v1/mounts" && req.method === "GET")
    return handleListMounts(res);
  if (pathname === "/v1/mounts" && req.method === "POST")
    return handleCreateMount(req, res);
  if (pathname.startsWith("/v1/mounts/") && req.method === "DELETE")
    return handleDeleteMount(req, res, pathname);

  if (pathname === "/v1/files/list" && req.method === "GET")
    return handleFileList(req, res, url);
  if (pathname === "/v1/files/tree" && req.method === "GET")
    return handleFileTree(req, res, url);
  if (pathname === "/v1/files/stat" && req.method === "GET")
    return handleFileStat(req, res, url);
  if (pathname === "/v1/files/read" && req.method === "GET")
    return handleFileRead(req, res, url);
  if (pathname === "/v1/files/write" && req.method === "POST")
    return handleFileWrite(req, res);
  if (pathname === "/v1/files/mkdir" && req.method === "POST")
    return handleFileMkdir(req, res);
  if (pathname === "/v1/files/delete" && req.method === "DELETE")
    return handleFileDelete(req, res);
  if (pathname === "/v1/files/stream" && req.method === "GET")
    return handleFileStreamDownload(req, res, url);
  if (pathname === "/v1/files/stream" && ["PUT", "POST"].includes(req.method))
    return handleFileStreamUpload(req, res, url);
  if (pathname === "/v1/files/watch" && req.method === "GET")
    return handleFileWatch(req, res, url);

  if (pathname === "/v1/directories/tar" && req.method === "GET")
    return handleDirectoryTarDownload(req, res, url);
  if (
    pathname === "/v1/directories/tar" &&
    ["PUT", "POST"].includes(req.method)
  )
    return handleDirectoryTarUpload(req, res, url);
  if (pathname === "/v1/directories/sync-copy" && req.method === "POST")
    return handleDirectorySyncCopy(req, res);

  if (pathname === "/v1/transfers/uploads" && req.method === "POST")
    return handleCreateChunkUpload(req, res);
  if (
    /^\/v1\/transfers\/uploads\/[^/]+\/chunks\/\d+$/.test(pathname) &&
    ["PUT", "POST"].includes(req.method)
  )
    return handleUploadChunk(req, res, pathname);
  if (
    /^\/v1\/transfers\/uploads\/[^/]+\/complete$/.test(pathname) &&
    req.method === "POST"
  )
    return handleCompleteChunkUpload(req, res, pathname);
  if (/^\/v1\/transfers\/[^/]+$/.test(pathname) && req.method === "GET")
    return handleGetTransfer(req, res, pathname);

  if (pathname === "/v1/remote/download" && req.method === "POST")
    return handleRemoteDownload(req, res);
  if (pathname === "/v1/remote/upload" && req.method === "POST")
    return handleRemoteUpload(req, res);

  if (pathname === "/v1/exec" && req.method === "GET")
    return handleListExecutions(req, res, url);
  if (pathname === "/v1/exec" && req.method === "POST")
    return handleRunCommand(req, res);
  if (/^\/v1\/exec\/[^/]+$/.test(pathname) && req.method === "GET")
    return handleGetExecution(req, res, pathname);
  if (/^\/v1\/exec\/[^/]+$/.test(pathname) && req.method === "DELETE")
    return handleKillExecution(req, res, pathname);
  if (/^\/v1\/exec\/[^/]+\/logs$/.test(pathname) && req.method === "GET")
    return handleGetExecutionLogs(req, res, pathname, url);
  if (
    /^\/v1\/exec\/[^/]+\/logs\/stream$/.test(pathname) &&
    req.method === "GET"
  )
    return handleStreamExecutionLogs(req, res, pathname, url);
  if (/^\/v1\/exec\/[^/]+\/stdin$/.test(pathname) && req.method === "POST")
    return handleWriteStdin(req, res, pathname);
  if (/^\/v1\/exec\/[^/]+\/signal$/.test(pathname) && req.method === "POST")
    return handleSignalExecution(req, res, pathname);

  if (pathname === "/v1/python/run" && req.method === "POST")
    return handlePythonRun(req, res);
  if (pathname === "/v1/node/install" && req.method === "POST")
    return handleNodeInstall(req, res);
  if (pathname === "/v1/playwright/screenshot" && req.method === "POST")
    return handlePlaywrightScreenshot(req, res);
  if (pathname === "/v1/playwright/test" && req.method === "POST")
    return handlePlaywrightTest(req, res);

  if (pathname === "/v1/ports/list" && req.method === "GET")
    return handlePortsList(req, res);
  if (pathname === "/v1/ports/wait" && req.method === "POST")
    return handlePortWait(req, res);
  if (pathname === "/v1/ports/http" && req.method === "POST")
    return handlePortHttp(req, res);
  if (/^\/v1\/ports\/\d+\/proxy(\/.*)?$/.test(pathname))
    return handlePortProxy(req, res, pathname, url);

  sendJson(res, 404, {
    ok: false,
    error: {
      code: "NOT_FOUND",
      message: `${req.method} ${pathname} not found`,
    },
  });
}

function isPublicHealthRoute(pathname, method) {
  return (
    method === "GET" &&
    ["/__worker/health", "/health", "/ready"].includes(pathname)
  );
}

function isPublicDiscoveryRoute(pathname, method) {
  // Custom GPT Actions may probe /v1/info before a key is attached. Keep only
  // sanitized metadata public; all data-bearing routes still require x-api-key.
  return method === "GET" && pathname === "/v1/info" && CONFIG.publicInfo;
}

function healthData() {
  return {
    service: SERVICE,
    version: VERSION,
    status: state.startupErrors.length ? "degraded" : "healthy",
    startedAt: state.serverStartedAt,
    startupErrors: state.startupErrors,
    recentErrorCount: state.serverErrors.length,
    requestErrorCount: state.requestErrorCount,
    processFaultCount: state.processFaultCount,
    lastError: state.lastError,
    lastProcessFault: state.lastProcessFault,
    socketTimeoutCount: state.socketTimeoutCount,
    lastSocketTimeout: state.lastSocketTimeout,
    warningCount: state.warningCount,
    lastWarning: state.lastWarning,
    errorLogPath: CONFIG.errorLogPath,
    crashProtection: {
      requestGuard: true,
      processGuard: true,
      streamGuard: true,
      responseWriteGuard: true,
      startupFallbacks: true,
      continuingOnRecoverableErrors: true,
    },
    workspace: CONFIG.workspaceRoot,
    publicBaseUrl: CONFIG.publicBaseUrl || null,
    inMemoryExecutionCount: state.executions.size,
    executionStore: executionStoreInfo(),
    mountCount: state.mounts.size,
    transferCount: state.transfers.size,
    rmRfAllowed: true,
    publicInfo: CONFIG.publicInfo,
    capabilities: [
      "exec-with-live-logs",
      "sse-log-streams",
      "stdin-signal-kill",
      "logical-host-mounts",
      "file-read-write-stream",
      "remote-download-upload-stream",
      "whole-directory-tar-stream",
      "chunked-large-file-upload",
      "directory-sync-copy",
      "directory-watch-sse",
      "python-run",
      "node-install",
      "playwright-screenshot-test",
      "port-wait-http-proxy",
      "rm-rf-allowed-by-command-policy",
      "cross-worker-execution-ledger",
      "optional-node-sqlite-execution-store",
      "sqlite-execution-log-table",
      "inline-json-execution-db-fallback",
      "persistent-execution-log-files",
      "crash-resistant-error-handling",
      "safe-response-writes",
      "guarded-sse-streams",
      "guarded-child-process-helpers",
      "runtime-error-ring-buffer",
      "server-error-sqlite-ledger",
      "quiet-http-socket-timeout-cleanup",
      "configurable-http-timeouts",
      "public-info-discovery",
      "safe-public-v1-info",
    ],
  };
}

function publicHealthData() {
  const data = healthData();
  return {
    service: data.service,
    version: data.version,
    status: data.status,
    startedAt: data.startedAt,
    recentErrorCount: data.recentErrorCount,
    requestErrorCount: data.requestErrorCount,
    processFaultCount: data.processFaultCount,
    socketTimeoutCount: data.socketTimeoutCount,
    warningCount: data.warningCount,
    crashProtection: data.crashProtection,
    publicBaseUrl: data.publicBaseUrl,
    inMemoryExecutionCount: data.inMemoryExecutionCount,
    executionStore: publicExecutionStoreInfo(),
    mountCount: data.mountCount,
    transferCount: data.transferCount,
    rmRfAllowed: data.rmRfAllowed,
    publicInfo: data.publicInfo,
    capabilities: data.capabilities,
  };
}

function publicExecutionStoreInfo() {
  const info = executionStoreInfo();
  return {
    driver: info.driver,
    crossWorker: info.crossWorker,
    executionCount: info.executionCount ?? null,
    sqliteEnabled: Boolean(info.sqlitePath),
  };
}

function publicInfoConfig() {
  return {
    defaultTimeoutSeconds: CONFIG.defaultTimeoutSeconds,
    maxTimeoutSeconds: CONFIG.maxTimeoutSeconds,
    defaultChunkSizeBytes: CONFIG.defaultChunkSizeBytes,
    maxStreamBytes: CONFIG.maxStreamBytes,
    commandBlocklistDisabled: CONFIG.disableCommandBlocklist,
    rmRfAllowed: true,
    publicInfo: CONFIG.publicInfo,
    authentication: {
      requiredForProtectedRoutes: !CONFIG.allowNoApiKey,
      apiKeyHeader: "x-api-key",
      bearerAuthorizationSupported: true,
    },
    socketTimeouts: {
      requestTimeoutMs: CONFIG.requestSocketTimeoutMs,
      httpSocketIdleTimeoutMs: CONFIG.httpSocketIdleTimeoutMs,
      headersTimeoutMs: CONFIG.headersTimeoutMs,
      keepAliveTimeoutMs: CONFIG.keepAliveTimeoutMs,
      logSocketTimeouts: CONFIG.logSocketTimeouts,
      logProcessWarnings: CONFIG.logProcessWarnings,
      count: state.socketTimeoutCount,
      last: state.lastSocketTimeout,
    },
    executionStore: publicExecutionStoreInfo(),
  };
}

function privateInfoConfig() {
  return {
    ...publicInfoConfig(),
    allowAllHostPaths: CONFIG.allowAllHostPaths,
    mountAllowlist: CONFIG.mountAllowlist,
    worker: PROCESS_OWNER,
    executionStoreMode: CONFIG.executionStoreMode,
    executionDbDir: CONFIG.executionDbDir,
    executionDbPath: CONFIG.executionDbPath,
    errorLogPath: CONFIG.errorLogPath,
    executionStore: executionStoreInfo(),
  };
}

function handleInfo(res, context = {}) {
  const authenticated = Boolean(context.authorized);
  sendJson(res, 200, {
    ok: true,
    data: {
      ...(authenticated ? healthData() : publicHealthData()),
      auth: {
        authenticated,
        publicInfo: !authenticated,
        protectedRoutesRequireApiKey: !CONFIG.allowNoApiKey,
        apiKeyHeader: "x-api-key",
        bearerAuthorizationSupported: true,
      },
      config: authenticated ? privateInfoConfig() : publicInfoConfig(),
      routes: {
        openapi: "/openapi.yaml",
        prompt: "/custom-gpt-prompt.md",
        errors: "/v1/errors",
      },
    },
  });
}

function handleListServerErrors(req, res, url) {
  const limit = Math.min(
    Math.max(Number(url.searchParams.get("limit") || 50), 1),
    500,
  );
  const recent = state.serverErrors.slice(-limit).reverse();
  sendJson(res, 200, {
    ok: true,
    data: {
      count: recent.length,
      requestErrorCount: state.requestErrorCount,
      processFaultCount: state.processFaultCount,
      lastError: state.lastError,
      lastProcessFault: state.lastProcessFault,
      errorLogPath: CONFIG.errorLogPath,
      errors: recent,
    },
  });
}

function isAuthorized(req) {
  if (CONFIG.allowNoApiKey) return true;
  if (!CONFIG.apiKey) return false;
  const provided =
    req.headers["x-api-key"] || extractBearer(req.headers.authorization);
  if (!provided || Array.isArray(provided)) return false;
  return safeEqual(String(provided), CONFIG.apiKey);
}

function extractBearer(value) {
  if (!value) return null;
  const text = String(value);
  if (!text.startsWith("Bearer ")) return null;
  return text.slice("Bearer ".length).trim();
}

function safeEqual(a, b) {
  const ah = crypto.createHash("sha256").update(a).digest();
  const bh = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(ah, bh);
}

function numberFromEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === null || raw === "") return fallback;
  const value = Number(raw);
  return Number.isFinite(value) && value >= 0 ? value : fallback;
}

function configureHttpTimeouts(httpServer) {
  const requestTimeoutMs = Math.max(
    0,
    Number(CONFIG.requestSocketTimeoutMs || 0),
  );
  const idleTimeoutMs = Math.max(
    0,
    Number(CONFIG.httpSocketIdleTimeoutMs || 0),
  );
  const keepAliveTimeoutMs = Math.max(
    1000,
    Number(CONFIG.keepAliveTimeoutMs || 15000),
  );
  let headersTimeoutMs = Math.max(
    1000,
    Number(CONFIG.headersTimeoutMs || 120000),
  );
  if (requestTimeoutMs > 0 && headersTimeoutMs > requestTimeoutMs) {
    headersTimeoutMs = Math.max(1000, requestTimeoutMs - 1000);
  }

  // requestTimeout controls full request-body deadlines. 0 disables it, which is
  // safer for large Custom GPT uploads and tar streams.
  httpServer.requestTimeout = requestTimeoutMs;
  // timeout controls inactive sockets during a request. 0 disables it.
  httpServer.timeout = idleTimeoutMs;
  // headersTimeout still protects slow header sends.
  httpServer.headersTimeout = headersTimeoutMs;
  // keepAliveTimeout closes idle keep-alive sockets after a response. Those
  // closures are normal and must not be recorded as INTERNAL_ERROR.
  httpServer.keepAliveTimeout = keepAliveTimeoutMs;
}

function handleHttpSocketTimeout(socket) {
  try {
    state.socketTimeoutCount += 1;
    state.lastSocketTimeout = {
      timestamp: new Date().toISOString(),
      remoteAddress: socket?.remoteAddress || null,
      remotePort: socket?.remotePort || null,
      localPort: socket?.localPort || null,
      destroyed: Boolean(socket?.destroyed),
    };
  } catch {}

  if (CONFIG.logSocketTimeouts) {
    logOperationalEvent("http_socket_timeout_cleanup", {
      remoteAddress: socket?.remoteAddress || null,
      remotePort: socket?.remotePort || null,
      localPort: socket?.localPort || null,
      keepAliveTimeoutMs: CONFIG.keepAliveTimeoutMs,
      httpSocketIdleTimeoutMs: CONFIG.httpSocketIdleTimeoutMs,
      requestTimeoutMs: CONFIG.requestSocketTimeoutMs,
    });
  }

  // Destroy only the timed-out socket. Do not throw, do not write a stack trace,
  // and do not record this as a server error. Idle keep-alive timeouts are normal.
  try {
    socket?.destroy?.();
  } catch (error) {
    logServerError("http_socket_timeout_destroy_failed", error);
  }
}

function logOperationalEvent(event, payload = {}) {
  try {
    console.log(
      stringifySafe({
        timestamp: new Date().toISOString(),
        event,
        ...sanitizeDiagnosticValue(payload),
      }),
    );
  } catch {}
}

function sendJson(res, status, payload) {
  try {
    if (!res || res.destroyed || res.writableEnded) return false;
    if (res.headersSent) {
      safeEndResponse(
        res,
        new Error("response headers were already sent before JSON response"),
      );
      return false;
    }
    const body =
      stringifySafe(payload) ||
      '{"ok":false,"error":{"code":"JSON_STRINGIFY_FAILED","message":"Could not serialize response"}}';
    res.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    });
    res.end(body);
    return true;
  } catch (error) {
    logServerError("send_json_failed", error, {
      status,
      payloadPreview: diagnosticPreview(payload),
    });
    safeEndResponse(res, error);
    return false;
  }
}

function sendEmpty(res, status = 204) {
  try {
    if (!res || res.destroyed || res.writableEnded) return false;
    if (!res.headersSent) res.writeHead(status);
    res.end();
    return true;
  } catch (error) {
    logServerError("send_empty_failed", error, { status });
    safeEndResponse(res, error);
    return false;
  }
}

function sendError(res, status, error) {
  const normalized = normalizeError(error);
  return sendJson(res, status, {
    ok: false,
    error: {
      code: normalized.code,
      message: normalized.message,
      details: normalized.details ?? undefined,
    },
  });
}

function sendStaticText(res, filePath) {
  try {
    if (!fs.existsSync(filePath))
      return sendJson(res, 404, {
        ok: false,
        error: { code: "NOT_FOUND", message: "Static file not found" },
      });
    if (
      !safeWriteHead(res, 200, {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "no-store",
      })
    )
      return false;
    safePipeToResponse(
      fs.createReadStream(filePath),
      res,
      "static_text_stream_error",
    );
    return true;
  } catch (error) {
    logServerError("send_static_text_failed", error, { filePath });
    if (!res?.headersSent)
      return sendError(res, error?.statusCode || 500, error);
    safeEndResponse(res, error);
    return false;
  }
}

function sendStaticYaml(res, filePath) {
  try {
    if (!fs.existsSync(filePath))
      return sendJson(res, 404, {
        ok: false,
        error: { code: "NOT_FOUND", message: "OpenAPI YAML not found" },
      });
    if (
      !safeWriteHead(res, 200, {
        "content-type": "application/yaml; charset=utf-8",
        "cache-control": "no-store",
      })
    )
      return false;
    safePipeToResponse(
      fs.createReadStream(filePath),
      res,
      "static_yaml_stream_error",
    );
    return true;
  } catch (error) {
    logServerError("send_static_yaml_failed", error, { filePath });
    if (!res?.headersSent)
      return sendError(res, error?.statusCode || 500, error);
    safeEndResponse(res, error);
    return false;
  }
}

function safeWriteHead(res, status, headers = {}) {
  try {
    if (!res || res.destroyed || res.writableEnded) return false;
    if (!res.headersSent) res.writeHead(status, headers);
    return true;
  } catch (error) {
    logServerError("response_write_head_failed", error, { status });
    safeEndResponse(res, error);
    return false;
  }
}

function safePipeToResponse(readable, res, event = "stream_error") {
  let finished = false;
  const cleanup = () => {
    if (finished) return;
    finished = true;
    try {
      if (!readable.destroyed) readable.destroy();
    } catch (error) {
      logServerError(`${event}_cleanup_failed`, error);
    }
  };
  try {
    res.once?.("close", cleanup);
    pipeline(readable, res)
      .catch((error) => {
        if (res.destroyed || error?.code === "ERR_STREAM_PREMATURE_CLOSE") {
          logServerError(`${event}_closed`, error);
          return;
        }
        logServerError(event, error);
        if (!res.headersSent) sendError(res, error?.statusCode || 500, error);
        else safeEndResponse(res, error);
      })
      .finally(() => {
        finished = true;
        try {
          res.off?.("close", cleanup);
        } catch {}
      });
    return true;
  } catch (error) {
    logServerError(`${event}_pipe_setup_failed`, error);
    if (!res.headersSent) sendError(res, error?.statusCode || 500, error);
    else safeEndResponse(res, error);
    return false;
  }
}

function safeEndResponse(res, error) {
  try {
    if (!res || res.destroyed || res.writableEnded) return;
    res.end();
  } catch (endError) {
    logServerError("response_end_failed", endError, {
      originalError: normalizeError(error),
    });
    try {
      res.destroy?.();
    } catch (destroyError) {
      logServerError("response_destroy_failed", destroyError);
    }
  }
}

function safeDestroy(stream, error = null) {
  try {
    if (stream && !stream.destroyed) stream.destroy(error || undefined);
  } catch (destroyError) {
    logServerError("stream_destroy_failed", destroyError, {
      originalError: error ? normalizeError(error) : null,
    });
  }
}

function safeWriteSse(
  res,
  event,
  data,
  logEvent = "sse_write_error",
  extra = {},
) {
  try {
    if (!res || res.writableEnded || res.destroyed) return false;
    return res.write(`event: ${event}\ndata: ${stringifySafe(data)}\n\n`);
  } catch (error) {
    logServerError(logEvent, error, { event, ...extra });
    safeEndResponse(res, error);
    return false;
  }
}

function makeStreamErrorTracker(stream, event = "stream_error", extra = {}) {
  let error = null;
  const promise = new Promise((resolve) => {
    stream.once("error", (streamError) => {
      error = streamError;
      logServerError(event, streamError, extra);
      resolve(streamError);
    });
  });
  return {
    promise,
    get error() {
      return error;
    },
  };
}

function normalizeError(error) {
  if (error instanceof Error)
    return {
      code: error.code || "INTERNAL_ERROR",
      name: error.name,
      message: error.message,
      details: sanitizeDiagnosticValue(error.details),
      stack: error.stack,
    };
  if (error && typeof error === "object") {
    const message = error.message
      ? String(error.message)
      : diagnosticPreview(error);
    return {
      code: error.code || "INTERNAL_ERROR",
      name: error.name,
      message,
      details: sanitizeDiagnosticValue(error.details),
    };
  }
  return { code: "INTERNAL_ERROR", message: String(error) };
}

function logServerError(event, error, extra = {}) {
  const normalized = normalizeError(error);
  const payload = {
    timestamp: new Date().toISOString(),
    event,
    ...sanitizeDiagnosticValue(extra),
    error: normalized,
  };
  try {
    state.serverErrors.push({
      timestamp: payload.timestamp,
      event,
      ...sanitizeDiagnosticValue(extra),
      error: { code: normalized.code, message: normalized.message },
    });
    const max = Math.max(1, Number(CONFIG.maxServerErrors || 1000));
    if (state.serverErrors.length > max)
      state.serverErrors.splice(0, state.serverErrors.length - max);
    state.lastError = {
      timestamp: payload.timestamp,
      event,
      code: normalized.code,
      message: normalized.message,
    };
  } catch {}
  const line = stringifySafe(payload) || String(error);
  try {
    console.error(line);
  } catch {
    try {
      console.error(String(error));
    } catch {}
  }
  try {
    fs.appendFileSync(CONFIG.errorLogPath, line + "\n");
  } catch {}
  try {
    state.executionStore?.sqlite?.errorInsert?.run(
      crypto.randomUUID(),
      payload.timestamp,
      event,
      normalized.code || null,
      normalized.message || null,
      line,
    );
  } catch {}
}

function installProcessErrorGuards() {
  process.on("unhandledRejection", (reason) =>
    handleProcessFault("unhandled_rejection", reason),
  );
  process.on("uncaughtException", (error, origin) =>
    handleProcessFault("uncaught_exception", error, { origin }),
  );
  process.on("uncaughtExceptionMonitor", (error, origin) =>
    handleProcessFault("uncaught_exception_monitor", error, { origin }),
  );
  process.on("warning", handleProcessWarning);
  process.on("multipleResolves", (type, promise, reason) =>
    handleProcessFault("multiple_resolves", reason || new Error(String(type)), {
      type,
    }),
  );
}

function handleProcessFault(event, error, extra = {}) {
  try {
    state.processFaultCount += 1;
    state.lastProcessFault = {
      timestamp: new Date().toISOString(),
      event,
      ...sanitizeDiagnosticValue(extra),
      error: normalizeError(error),
    };
  } catch {}
  logServerError(event, error, extra);
}

function handleProcessWarning(warning) {
  const normalized = normalizeError(warning);
  try {
    state.warningCount += 1;
    state.lastWarning = {
      timestamp: new Date().toISOString(),
      code: normalized.code,
      name: normalized.name,
      message: normalized.message,
    };
  } catch {}
  if (CONFIG.logProcessWarnings) {
    logOperationalEvent("process_warning", {
      warning: {
        code: normalized.code,
        name: normalized.name,
        message: normalized.message,
      },
    });
  }
}

function safeCall(event, fn, extra = {}) {
  try {
    return fn();
  } catch (error) {
    logServerError(event, error, extra);
    return undefined;
  }
}

function safeDetachedAsync(event, fn, extra = {}) {
  Promise.resolve()
    .then(fn)
    .catch((error) => logServerError(event, error, extra));
}

function safeSetTimeout(fn, ms, event, extra = {}) {
  const timer = setTimeout(() => safeCall(event, fn, extra), ms);
  timer.unref?.();
  return timer;
}

function safeSetInterval(fn, ms, event, extra = {}) {
  const timer = setInterval(() => safeCall(event, fn, extra), ms);
  timer.unref?.();
  return timer;
}

function stringifySafe(value, space = 0) {
  const seen = new WeakSet();
  try {
    return (
      JSON.stringify(
        value,
        (_key, entry) => {
          if (typeof entry === "bigint") return entry.toString();
          if (entry instanceof Error) return normalizeError(entry);
          if (entry && typeof entry === "object") {
            if (seen.has(entry)) return "[Circular]";
            seen.add(entry);
          }
          return entry;
        },
        space,
      ) ?? "null"
    );
  } catch (error) {
    try {
      return JSON.stringify({
        error: {
          code: "JSON_STRINGIFY_FAILED",
          message: String(error?.message || error),
        },
      });
    } catch {
      return null;
    }
  }
}

function sanitizeDiagnosticValue(value, seen = new WeakSet()) {
  if (value === undefined) return undefined;
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "function")
    return `[Function ${value.name || "anonymous"}]`;
  if (!value || typeof value !== "object") return value;
  if (value instanceof Error) return normalizeError(value);
  if (Buffer.isBuffer(value)) return `[Buffer ${value.length} bytes]`;
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  if (Array.isArray(value))
    return value
      .slice(0, 1000)
      .map((item) => sanitizeDiagnosticValue(item, seen));
  const out = {};
  for (const [key, item] of Object.entries(value).slice(0, 1000))
    out[key] = sanitizeDiagnosticValue(item, seen);
  return out;
}

function diagnosticPreview(value) {
  const text = stringifySafe(sanitizeDiagnosticValue(value));
  if (!text) return Object.prototype.toString.call(value);
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}

async function readJson(req, maxBytes = CONFIG.maxJsonBodyBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes)
      throw Object.assign(new Error(`JSON body exceeds ${maxBytes} bytes`), {
        statusCode: 413,
        code: "BODY_TOO_LARGE",
      });
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch (error) {
    throw Object.assign(new Error(`Invalid JSON: ${error.message}`), {
      statusCode: 400,
      code: "INVALID_JSON",
    });
  }
}

function logRequest(payload) {
  try {
    console.log(
      stringifySafe({
        timestamp: new Date().toISOString(),
        ...sanitizeDiagnosticValue(payload),
      }),
    );
  } catch {}
}

function oneLineQuery(url) {
  const entries = Object.fromEntries(url.searchParams.entries());
  if (entries.path) entries.path = redactPathForLog(entries.path);
  return entries;
}

function redactPathForLog(value) {
  return String(value).replace(
    /(token|key|secret|password)=([^&]+)/gi,
    "$1=[REDACTED]",
  );
}

function resolveTargetPath({ path: requestedPath = ".", mountId = null }) {
  const base = mountId ? getMountRoot(String(mountId)) : CONFIG.workspaceRoot;
  const raw = String(requestedPath || ".");
  let candidate;

  if (!mountId && (raw === "/workspace" || raw.startsWith("/workspace/"))) {
    candidate = path.resolve(
      CONFIG.workspaceRoot,
      raw.replace(/^\/workspace\/?/, ""),
    );
  } else if (
    mountId &&
    (raw === "/workspace" || raw.startsWith("/workspace/"))
  ) {
    candidate = path.resolve(base, raw.replace(/^\/workspace\/?/, ""));
  } else if (path.isAbsolute(raw)) {
    const resolvedRaw = path.resolve(expandHome(raw));
    if (resolvedRaw === base || resolvedRaw.startsWith(base + path.sep))
      candidate = resolvedRaw;
    else candidate = path.resolve(base, raw.replace(/^\/+/, ""));
  } else {
    candidate = path.resolve(base, raw);
  }

  assertInsideBase(candidate, base);
  return {
    absolutePath: candidate,
    base,
    relativePath: path.relative(base, candidate) || ".",
    mountId: mountId || null,
  };
}

function getPathTargetFromQuery(url) {
  return resolveTargetPath({
    path: url.searchParams.get("path") || ".",
    mountId: url.searchParams.get("mountId") || null,
  });
}

function getMountRoot(mountId) {
  const mount = state.mounts.get(mountId);
  if (!mount)
    throw Object.assign(new Error(`Unknown mountId: ${mountId}`), {
      statusCode: 404,
      code: "UNKNOWN_MOUNT",
    });
  return mount.hostPath;
}

function assertInsideBase(candidate, base) {
  const resolvedCandidate = path.resolve(candidate);
  const resolvedBase = path.resolve(base);
  if (
    resolvedCandidate !== resolvedBase &&
    !resolvedCandidate.startsWith(resolvedBase + path.sep)
  ) {
    throw Object.assign(new Error(`Path escapes allowed root: ${candidate}`), {
      statusCode: 400,
      code: "PATH_ESCAPE",
    });
  }
}

function isHostPathAllowed(hostPath) {
  const resolved = path.resolve(expandHome(hostPath));
  if (CONFIG.allowAllHostPaths) return true;
  return CONFIG.mountAllowlist.some(
    (allowed) =>
      resolved === allowed || resolved.startsWith(allowed + path.sep),
  );
}

function safeMountName(name) {
  const cleaned = String(name || "mount")
    .toLowerCase()
    .replace(/[^a-z0-9_.-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || `mount-${crypto.randomUUID().slice(0, 8)}`;
}

function expandHome(value) {
  if (!value) return value;
  if (value === "~") return os.homedir();
  if (String(value).startsWith("~/"))
    return path.join(os.homedir(), String(value).slice(2));
  return String(value);
}

async function ensureMountSymlink(mountId, hostPath) {
  const linkPath = path.join(
    CONFIG.workspaceRoot,
    ".sandbox",
    "mounts",
    mountId,
  );
  await fsp.rm(linkPath, { force: true, recursive: true }).catch(() => {});
  await fsp.symlink(hostPath, linkPath, "dir").catch(() => {});
}

async function handleListMounts(res) {
  sendJson(res, 200, {
    ok: true,
    data: { mounts: [...state.mounts.values()] },
  });
}

async function handleCreateMount(req, res) {
  const body = await readJson(req);
  const hostPath = path.resolve(expandHome(String(body.hostPath || "")));
  if (!hostPath)
    throw Object.assign(new Error("hostPath is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  if (!isHostPathAllowed(hostPath)) {
    sendJson(res, 403, {
      ok: false,
      error: {
        code: "HOST_PATH_NOT_ALLOWED",
        message:
          "hostPath is outside MOUNT_ALLOWLIST. Set MOUNT_ALLOWLIST or ALLOW_ALL_HOST_PATHS=true if intentional.",
        details: CONFIG.mountAllowlist,
      },
    });
    return;
  }
  const stat = await fsp.stat(hostPath);
  if (!stat.isDirectory())
    throw Object.assign(new Error("hostPath must be a directory"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const mountId = safeMountName(body.name || path.basename(hostPath));
  const mount = {
    mountId,
    name: mountId,
    hostPath,
    createdAt: new Date().toISOString(),
    boot: false,
  };
  state.mounts.set(mountId, mount);
  if (body.symlinkIntoWorkspace !== false)
    await ensureMountSymlink(mountId, hostPath);
  sendJson(res, 200, { ok: true, data: mount });
}

async function handleDeleteMount(req, res, pathname) {
  const mountId = decodeURIComponent(pathname.split("/").at(-1) || "");
  const existed = state.mounts.delete(mountId);
  await fsp
    .rm(path.join(CONFIG.workspaceRoot, ".sandbox", "mounts", mountId), {
      force: true,
      recursive: true,
    })
    .catch(() => {});
  sendJson(res, 200, { ok: true, data: { mountId, deleted: existed } });
}

async function handleFileList(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const entries = await fsp.readdir(target.absolutePath, {
    withFileTypes: true,
  });
  const data = await Promise.all(
    entries.map(async (entry) => {
      const absolute = path.join(target.absolutePath, entry.name);
      const stat = await fsp.stat(absolute).catch(() => null);
      return {
        name: entry.name,
        path: path.join(target.relativePath, entry.name),
        type: entry.isDirectory()
          ? "directory"
          : entry.isFile()
            ? "file"
            : "other",
        size: stat?.size ?? null,
        modifiedAt: stat?.mtime?.toISOString?.() ?? null,
      };
    }),
  );
  sendJson(res, 200, {
    ok: true,
    data: { mountId: target.mountId, path: target.relativePath, entries: data },
  });
}

async function handleFileTree(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const depth = Math.min(Number(url.searchParams.get("depth") || 3), 10);
  const limit = Math.min(Number(url.searchParams.get("limit") || 1000), 10000);
  const entries = [];
  await walkTree(
    target.absolutePath,
    target.relativePath,
    depth,
    entries,
    limit,
  );
  sendJson(res, 200, {
    ok: true,
    data: { mountId: target.mountId, path: target.relativePath, entries },
  });
}

async function walkTree(absoluteDir, relativeDir, depth, entries, limit) {
  if (depth < 0 || entries.length >= limit) return;
  let dirents = [];
  try {
    dirents = await fsp.readdir(absoluteDir, { withFileTypes: true });
  } catch {
    return;
  }
  dirents.sort(
    (a, b) =>
      Number(b.isDirectory()) - Number(a.isDirectory()) ||
      a.name.localeCompare(b.name),
  );
  for (const dirent of dirents) {
    if (entries.length >= limit) return;
    if (["node_modules", ".git", ".sandbox"].includes(dirent.name)) continue;
    const rel = path.join(relativeDir, dirent.name);
    const abs = path.join(absoluteDir, dirent.name);
    const stat = await fsp.stat(abs).catch(() => null);
    entries.push({
      path: rel,
      type: dirent.isDirectory()
        ? "directory"
        : dirent.isFile()
          ? "file"
          : "other",
      size: stat?.size ?? null,
      modifiedAt: stat?.mtime?.toISOString?.() ?? null,
    });
    if (dirent.isDirectory())
      await walkTree(abs, rel, depth - 1, entries, limit);
  }
}

async function handleFileStat(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const stat = await fsp.stat(target.absolutePath);
  sendJson(res, 200, {
    ok: true,
    data: {
      mountId: target.mountId,
      path: target.relativePath,
      type: stat.isDirectory() ? "directory" : stat.isFile() ? "file" : "other",
      size: stat.size,
      mode: `0${(stat.mode & 0o777).toString(8)}`,
      modifiedAt: stat.mtime.toISOString(),
      createdAt: stat.birthtime.toISOString(),
    },
  });
}

async function handleFileRead(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const maxBytes = Math.min(
    Number(url.searchParams.get("maxBytes") || CONFIG.maxReadFileBytes),
    CONFIG.maxStreamBytes,
  );
  const stat = await fsp.stat(target.absolutePath);
  if (!stat.isFile())
    throw Object.assign(new Error("Target is not a file"), {
      statusCode: 400,
      code: "NOT_FILE",
    });
  if (stat.size > maxBytes) {
    sendJson(res, 413, {
      ok: false,
      error: {
        code: "FILE_TOO_LARGE",
        message: `File is ${stat.size} bytes; maxBytes is ${maxBytes}. Use /v1/files/stream for large files.`,
      },
    });
    return;
  }
  const content = await fsp.readFile(target.absolutePath, "utf8");
  sendJson(res, 200, {
    ok: true,
    data: {
      mountId: target.mountId,
      path: target.relativePath,
      size: stat.size,
      content,
    },
  });
}

async function handleFileWrite(req, res) {
  const body = await readJson(req);
  const target = resolveTargetPath({ path: body.path, mountId: body.mountId });
  await fsp.mkdir(path.dirname(target.absolutePath), { recursive: true });
  const content = body.contentBase64
    ? Buffer.from(String(body.contentBase64), "base64")
    : String(body.content ?? "");
  await fsp.writeFile(
    target.absolutePath,
    content,
    body.contentBase64 ? undefined : "utf8",
  );
  if (body.mode)
    await fsp.chmod(target.absolutePath, parseInt(String(body.mode), 8));
  const stat = await fsp.stat(target.absolutePath);
  sendJson(res, 200, {
    ok: true,
    data: {
      mountId: target.mountId,
      path: target.relativePath,
      size: stat.size,
    },
  });
}

async function handleFileMkdir(req, res) {
  const body = await readJson(req);
  const target = resolveTargetPath({ path: body.path, mountId: body.mountId });
  await fsp.mkdir(target.absolutePath, { recursive: body.recursive !== false });
  sendJson(res, 200, {
    ok: true,
    data: { mountId: target.mountId, path: target.relativePath, created: true },
  });
}

async function handleFileDelete(req, res) {
  const body = await readJson(req);
  const target = resolveTargetPath({ path: body.path, mountId: body.mountId });
  if (target.absolutePath === target.base)
    throw Object.assign(new Error("Refusing to delete mount/workspace root"), {
      statusCode: 400,
      code: "REFUSE_ROOT_DELETE",
    });
  await fsp.rm(target.absolutePath, {
    recursive: body.recursive === true,
    force: body.force === true,
  });
  sendJson(res, 200, {
    ok: true,
    data: { mountId: target.mountId, path: target.relativePath, deleted: true },
  });
}

async function handleFileStreamDownload(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const stat = await fsp.stat(target.absolutePath);
  if (!stat.isFile())
    throw Object.assign(new Error("Target is not a file"), {
      statusCode: 400,
      code: "NOT_FILE",
    });
  if (stat.size > CONFIG.maxStreamBytes)
    throw Object.assign(
      new Error(`File exceeds MAX_STREAM_BYTES (${CONFIG.maxStreamBytes})`),
      { statusCode: 413, code: "FILE_TOO_LARGE" },
    );

  const range = req.headers.range;
  let start = 0;
  let end = stat.size - 1;
  let status = 200;
  if (range) {
    const match = /^bytes=(\d+)-(\d*)$/.exec(String(range));
    if (match) {
      start = Number(match[1]);
      end = match[2] ? Number(match[2]) : end;
      status = 206;
    }
  }
  if (start < 0 || end < start || end >= stat.size)
    throw Object.assign(new Error("Invalid byte range"), {
      statusCode: 416,
      code: "INVALID_RANGE",
    });

  res.writeHead(status, {
    "content-type": "application/octet-stream",
    "content-length": String(end - start + 1),
    "accept-ranges": "bytes",
    ...(status === 206
      ? { "content-range": `bytes ${start}-${end}/${stat.size}` }
      : {}),
    "content-disposition": `attachment; filename="${path.basename(target.absolutePath).replace(/"/g, "")}"`,
  });
  safePipeToResponse(
    fs.createReadStream(target.absolutePath, { start, end }),
    res,
    "file_download_stream_error",
  );
}

async function handleFileStreamUpload(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const overwrite = url.searchParams.get("overwrite") !== "false";
  if (!overwrite && fs.existsSync(target.absolutePath))
    throw Object.assign(
      new Error("Target already exists and overwrite=false"),
      { statusCode: 409, code: "EXISTS" },
    );
  await fsp.mkdir(path.dirname(target.absolutePath), { recursive: true });
  const result = await writeRequestToFile(
    req,
    target.absolutePath,
    CONFIG.maxStreamBytes,
  );
  const expectedSha256 = url.searchParams.get("sha256");
  if (expectedSha256 && result.sha256 !== expectedSha256) {
    await fsp.rm(target.absolutePath, { force: true }).catch(() => {});
    throw Object.assign(
      new Error(
        `sha256 mismatch expected=${expectedSha256} actual=${result.sha256}`,
      ),
      { statusCode: 422, code: "SHA256_MISMATCH" },
    );
  }
  sendJson(res, 200, {
    ok: true,
    data: {
      mountId: target.mountId,
      path: target.relativePath,
      size: result.sizeBytes,
      sha256: result.sha256,
    },
  });
}

async function handleFileWatch(req, res, url) {
  const target = getPathTargetFromQuery(url);
  if (
    !safeWriteHead(res, 200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache",
      connection: "keep-alive",
    })
  )
    return;
  let watcher;
  let heartbeat;
  let closed = false;
  const closeWatch = () => {
    closed = true;
    if (heartbeat) clearInterval(heartbeat);
    safeCall("file_watch_close_failed", () => watcher?.close?.(), {
      path: target.relativePath,
      mountId: target.mountId,
    });
  };
  try {
    watcher = fs.watch(
      target.absolutePath,
      {
        recursive:
          process.platform === "darwin" || process.platform === "win32",
      },
      (eventType, filename) => {
        if (closed) return;
        safeWriteSse(
          res,
          "change",
          {
            eventType,
            filename: filename ? String(filename) : null,
            timestamp: new Date().toISOString(),
          },
          "file_watch_sse_write_error",
          { path: target.relativePath, mountId: target.mountId },
        );
      },
    );
    watcher.on?.("error", (error) => {
      logServerError("file_watch_error", error, {
        path: target.relativePath,
        mountId: target.mountId,
      });
      safeWriteSse(
        res,
        "error",
        normalizeError(error),
        "file_watch_sse_write_error",
        { path: target.relativePath, mountId: target.mountId },
      );
    });
  } catch (error) {
    logServerError("file_watch_start_error", error, {
      path: target.relativePath,
      mountId: target.mountId,
    });
    safeWriteSse(
      res,
      "error",
      normalizeError(error),
      "file_watch_sse_write_error",
      { path: target.relativePath, mountId: target.mountId },
    );
  }
  heartbeat = safeSetInterval(
    () => {
      if (!closed)
        safeWriteSse(
          res,
          "heartbeat",
          { ok: true, timestamp: new Date().toISOString() },
          "file_watch_heartbeat_error",
          { path: target.relativePath, mountId: target.mountId },
        );
    },
    15000,
    "file_watch_heartbeat_callback_error",
    { path: target.relativePath, mountId: target.mountId },
  );
  req.on("close", closeWatch);
  res.on("error", (error) => {
    logServerError("file_watch_response_error", error, {
      path: target.relativePath,
      mountId: target.mountId,
    });
    closeWatch();
  });
}

async function handleDirectoryTarDownload(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const gzip = url.searchParams.get("gzip") !== "false";
  const stat = await fsp.stat(target.absolutePath);
  if (!stat.isDirectory())
    throw Object.assign(new Error("Target is not a directory"), {
      statusCode: 400,
      code: "NOT_DIRECTORY",
    });
  const filename = `${path.basename(target.absolutePath) || "workspace"}.tar${gzip ? ".gz" : ""}`;
  res.writeHead(200, {
    "content-type": gzip ? "application/gzip" : "application/x-tar",
    "content-disposition": `attachment; filename="${filename.replace(/"/g, "")}"`,
  });
  const args = [gzip ? "-czf" : "-cf", "-", "-C", target.absolutePath, "."];
  const tar = spawn("tar", args, { stdio: ["ignore", "pipe", "pipe"] });
  tar.stderr.on("data", (chunk) =>
    safeCall("tar_download_stderr_data_error", () =>
      console.error(`tar download: ${chunk}`),
    ),
  );
  tar.stderr.on("error", (error) =>
    logServerError("tar_download_stderr_error", error),
  );
  safePipeToResponse(tar.stdout, res, "tar_download_stream_error");
  tar.on("error", (error) => {
    if (!res.headersSent)
      sendJson(res, 500, {
        ok: false,
        error: { code: "TAR_FAILED", message: error.message },
      });
    else safeEndResponse(res, error);
  });
}

async function handleDirectoryTarUpload(req, res, url) {
  const target = getPathTargetFromQuery(url);
  const gzip = url.searchParams.get("gzip") !== "false";
  await fsp.mkdir(target.absolutePath, { recursive: true });
  const tmp = path.join(
    CONFIG.workspaceRoot,
    ".sandbox",
    "tmp",
    `upload-${crypto.randomUUID()}.tar${gzip ? ".gz" : ""}`,
  );
  try {
    await writeRequestToFile(req, tmp, CONFIG.maxStreamBytes);
    await validateTarEntries(tmp, gzip);
    await runProcessWait(
      "tar",
      [
        gzip ? "-xzf" : "-xf",
        tmp,
        "-C",
        target.absolutePath,
        "--no-same-owner",
        "--no-same-permissions",
      ],
      CONFIG.workspaceRoot,
      30000,
    );
  } finally {
    await fsp.rm(tmp, { force: true }).catch(() => {});
  }
  sendJson(res, 200, {
    ok: true,
    data: {
      mountId: target.mountId,
      path: target.relativePath,
      extracted: true,
    },
  });
}

async function validateTarEntries(tarPath, gzip) {
  const result = await collectProcess(
    "tar",
    [gzip ? "-tzf" : "-tf", tarPath],
    CONFIG.workspaceRoot,
    30000,
  );
  if (result.exitCode !== 0)
    throw new Error(`tar list failed: ${result.stderr}`);
  const entries = result.stdout.split(/\r?\n/).filter(Boolean);
  for (const entry of entries) {
    const normalized = path.posix.normalize(entry.replace(/\\/g, "/"));
    if (
      normalized.startsWith("/") ||
      normalized === ".." ||
      normalized.startsWith("../")
    )
      throw new Error(`Unsafe tar entry: ${entry}`);
  }
}

async function handleDirectorySyncCopy(req, res) {
  const body = await readJson(req);
  const source = resolveTargetPath({
    path: body.sourcePath,
    mountId: body.sourceMountId,
  });
  const target = resolveTargetPath({
    path: body.targetPath,
    mountId: body.targetMountId,
  });
  const command = `mkdir -p ${shellEscape(target.absolutePath)} && rsync -a --delete --exclude node_modules --exclude .git ${shellEscape(source.absolutePath)}/ ${shellEscape(target.absolutePath)}/`;
  const execution = startExecution({
    command,
    cwd: CONFIG.workspaceRoot,
    timeoutSeconds: body.timeoutSeconds ?? 1800,
    env: {},
  });
  sendJson(res, 202, { ok: true, data: executionSummary(execution) });
}

async function handleCreateChunkUpload(req, res) {
  const body = await readJson(req);
  const target = resolveTargetPath({ path: body.path, mountId: body.mountId });
  const uploadId = crypto.randomUUID();
  const chunkSizeBytes = Number(
    body.chunkSizeBytes || CONFIG.defaultChunkSizeBytes,
  );
  const sizeBytes = Number(body.sizeBytes || 0);
  if (sizeBytes > CONFIG.maxStreamBytes)
    throw Object.assign(
      new Error(`Upload exceeds MAX_STREAM_BYTES (${CONFIG.maxStreamBytes})`),
      { statusCode: 413, code: "UPLOAD_TOO_LARGE" },
    );
  const tempDir = path.join(
    CONFIG.workspaceRoot,
    ".sandbox",
    "tmp",
    `upload-${uploadId}`,
  );
  await fsp.mkdir(tempDir, { recursive: true });
  const transfer = {
    transferId: uploadId,
    direction: "upload",
    status: "created",
    target,
    tempDir,
    sizeBytes,
    chunkSizeBytes,
    expectedSha256: body.expectedSha256 || null,
    receivedChunks: [],
    createdAt: new Date().toISOString(),
  };
  state.transfers.set(uploadId, transfer);
  sendJson(res, 200, { ok: true, data: sanitizeTransfer(transfer) });
}

async function handleUploadChunk(req, res, pathname) {
  const parts = pathname.split("/");
  const uploadId = parts[4];
  const chunkIndex = Number(parts[6]);
  const transfer = state.transfers.get(uploadId);
  if (!transfer)
    throw Object.assign(new Error(`Unknown upload: ${uploadId}`), {
      statusCode: 404,
      code: "UNKNOWN_UPLOAD",
    });
  if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0)
    throw Object.assign(new Error("Invalid chunk index"), {
      statusCode: 400,
      code: "BAD_CHUNK_INDEX",
    });
  const chunkPath = path.join(
    transfer.tempDir,
    String(chunkIndex).padStart(8, "0"),
  );
  await writeRequestToFile(
    req,
    chunkPath,
    transfer.chunkSizeBytes + 1024 * 1024,
  );
  if (!transfer.receivedChunks.includes(chunkIndex))
    transfer.receivedChunks.push(chunkIndex);
  transfer.status = "running";
  transfer.updatedAt = new Date().toISOString();
  sendJson(res, 200, { ok: true, data: sanitizeTransfer(transfer) });
}

async function handleCompleteChunkUpload(req, res, pathname) {
  const uploadId = pathname.split("/")[4];
  const transfer = state.transfers.get(uploadId);
  if (!transfer)
    throw Object.assign(new Error(`Unknown upload: ${uploadId}`), {
      statusCode: 404,
      code: "UNKNOWN_UPLOAD",
    });
  await fsp.mkdir(path.dirname(transfer.target.absolutePath), {
    recursive: true,
  });
  const chunks = [...transfer.receivedChunks].sort((a, b) => a - b);
  const expectedChunkCount = transfer.sizeBytes
    ? Math.ceil(transfer.sizeBytes / transfer.chunkSizeBytes)
    : null;
  if (expectedChunkCount !== null) {
    for (let i = 0; i < expectedChunkCount; i += 1)
      if (!chunks.includes(i))
        throw Object.assign(new Error(`Missing upload chunk ${i}`), {
          statusCode: 400,
          code: "MISSING_CHUNK",
        });
  }
  const out = fs.createWriteStream(transfer.target.absolutePath);
  const outError = makeStreamErrorTracker(
    out,
    "chunk_upload_output_stream_error",
    { transferId: uploadId, path: transfer.target.relativePath },
  );
  try {
    for (const chunkIndex of chunks) {
      const chunkPath = path.join(
        transfer.tempDir,
        String(chunkIndex).padStart(8, "0"),
      );
      await copyFileIntoWritable(chunkPath, out, outError);
    }
    out.end();
    const finishError = await Promise.race([
      once(out, "finish").then(() => null),
      outError.promise,
    ]);
    if (finishError) throw finishError;
  } catch (error) {
    safeDestroy(out, error);
    throw error;
  }
  const sha256 = await sha256File(transfer.target.absolutePath);
  if (transfer.expectedSha256 && sha256 !== transfer.expectedSha256)
    throw Object.assign(
      new Error(
        `sha256 mismatch expected=${transfer.expectedSha256} actual=${sha256}`,
      ),
      { statusCode: 422, code: "SHA256_MISMATCH" },
    );
  const stat = await fsp.stat(transfer.target.absolutePath);
  transfer.status = "completed";
  transfer.completedAt = new Date().toISOString();
  transfer.sha256 = sha256;
  transfer.sizeBytes = stat.size;
  await fsp.rm(transfer.tempDir, { recursive: true, force: true });
  sendJson(res, 200, { ok: true, data: sanitizeTransfer(transfer) });
}

async function handleGetTransfer(req, res, pathname) {
  const transferId = pathname.split("/").at(-1);
  const transfer = state.transfers.get(transferId);
  if (!transfer)
    throw Object.assign(new Error(`Unknown transfer: ${transferId}`), {
      statusCode: 404,
      code: "UNKNOWN_TRANSFER",
    });
  sendJson(res, 200, { ok: true, data: sanitizeTransfer(transfer) });
}

function sanitizeTransfer(transfer) {
  return {
    transferId: transfer.transferId,
    direction: transfer.direction,
    status: transfer.status,
    path: transfer.target?.relativePath ?? null,
    mountId: transfer.target?.mountId ?? null,
    sizeBytes: transfer.sizeBytes,
    chunkSizeBytes: transfer.chunkSizeBytes,
    receivedChunks: transfer.receivedChunks,
    sha256: transfer.sha256 ?? null,
    createdAt: transfer.createdAt,
    updatedAt: transfer.updatedAt ?? null,
    completedAt: transfer.completedAt ?? null,
  };
}

async function handleRemoteDownload(req, res) {
  const body = await readJson(req);
  if (!body.url)
    throw Object.assign(new Error("url is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const target = resolveTargetPath({ path: body.path, mountId: body.mountId });
  const overwrite = body.overwrite !== false;
  if (!overwrite && fs.existsSync(target.absolutePath))
    throw Object.assign(
      new Error("Target already exists and overwrite=false"),
      { statusCode: 409, code: "EXISTS" },
    );
  await fsp.mkdir(path.dirname(target.absolutePath), { recursive: true });
  const controller = new AbortController();
  const timer = safeSetTimeout(
    () => controller.abort(),
    Math.min(Number(body.timeoutSeconds || 1800), CONFIG.maxTimeoutSeconds) *
      1000,
    "remote_transfer_abort_timer_error",
    { path: target.relativePath },
  );
  try {
    const response = await fetch(String(body.url), {
      method: "GET",
      headers: sanitizeHeaders(body.headers),
      signal: controller.signal,
    });
    if (!response.ok || !response.body)
      throw Object.assign(
        new Error(
          `Remote download failed: ${response.status} ${response.statusText}`,
        ),
        { statusCode: 502, code: "REMOTE_DOWNLOAD_FAILED" },
      );
    const meter = hashMeter(CONFIG.maxStreamBytes);
    await pipeline(
      Readable.fromWeb(response.body),
      meter,
      fs.createWriteStream(target.absolutePath),
    );
    const result = meter.result();
    if (body.expectedSha256 && result.sha256 !== body.expectedSha256) {
      await fsp.rm(target.absolutePath, { force: true }).catch(() => {});
      throw Object.assign(
        new Error(
          `sha256 mismatch expected=${body.expectedSha256} actual=${result.sha256}`,
        ),
        { statusCode: 422, code: "SHA256_MISMATCH" },
      );
    }
    sendJson(res, 200, {
      ok: true,
      data: {
        mountId: target.mountId,
        path: target.relativePath,
        size: result.sizeBytes,
        sha256: result.sha256,
        status: response.status,
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

async function handleRemoteUpload(req, res) {
  const body = await readJson(req);
  if (!body.url)
    throw Object.assign(new Error("url is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const target = resolveTargetPath({ path: body.path, mountId: body.mountId });
  const stat = await fsp.stat(target.absolutePath);
  if (!stat.isFile())
    throw Object.assign(new Error("path must point to a file"), {
      statusCode: 400,
      code: "NOT_FILE",
    });
  if (stat.size > CONFIG.maxStreamBytes)
    throw Object.assign(
      new Error(`File exceeds MAX_STREAM_BYTES (${CONFIG.maxStreamBytes})`),
      { statusCode: 413, code: "FILE_TOO_LARGE" },
    );
  const controller = new AbortController();
  const timer = safeSetTimeout(
    () => controller.abort(),
    Math.min(Number(body.timeoutSeconds || 1800), CONFIG.maxTimeoutSeconds) *
      1000,
    "remote_transfer_abort_timer_error",
    { path: target.relativePath },
  );
  try {
    const response = await fetch(String(body.url), {
      method: String(body.method || "PUT").toUpperCase(),
      headers: sanitizeHeaders(body.headers),
      body: fs.createReadStream(target.absolutePath),
      duplex: "half",
      signal: controller.signal,
    });
    const responseText = await response.text().catch(() => "");
    sendJson(res, response.ok ? 200 : 502, {
      ok: response.ok,
      data: {
        mountId: target.mountId,
        path: target.relativePath,
        size: stat.size,
        remoteStatus: response.status,
        remoteStatusText: response.statusText,
        responseSnippet: responseText.slice(0, 2000),
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

function sanitizeHeaders(headers) {
  if (!headers || typeof headers !== "object" || Array.isArray(headers))
    return {};
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!/^[A-Za-z0-9_.:-]+$/.test(key)) continue;
    out[key] = String(value);
  }
  return out;
}

async function createExecutionStore() {
  const recordsDir = path.join(CONFIG.executionDbDir, "executions");
  const eventsPath = path.join(
    CONFIG.executionDbDir,
    "execution-events.ndjson",
  );
  await fsp.mkdir(recordsDir, { recursive: true });
  await fsp.mkdir(path.dirname(eventsPath), { recursive: true });
  let sqlite = null;
  if (["auto", "sqlite", "node:sqlite"].includes(CONFIG.executionStoreMode)) {
    sqlite = await tryOpenNodeSqliteExecutionDb();
    if (!sqlite && CONFIG.executionStoreMode !== "auto") {
      logServerError(
        "sqlite_execution_store_unavailable",
        new Error(
          "node:sqlite is unavailable; using dependency-free inline JSON DB fallback.",
        ),
        { dbPath: CONFIG.executionDbPath },
      );
    }
  }
  return {
    driver: sqlite ? "node:sqlite+inline-json" : "inline-json",
    recordsDir,
    eventsPath,
    sqlite,
    createdAt: new Date().toISOString(),
  };
}

async function tryOpenNodeSqliteExecutionDb() {
  try {
    const sqlite = await import("node:sqlite");
    const DatabaseSync = sqlite?.DatabaseSync;
    if (!DatabaseSync)
      throw new Error(
        "node:sqlite DatabaseSync is not available in this Node version",
      );
    await fsp.mkdir(path.dirname(CONFIG.executionDbPath), { recursive: true });
    const db = new DatabaseSync(CONFIG.executionDbPath);
    db.exec(`PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS executions (
      execution_id TEXT PRIMARY KEY,
      status TEXT,
      started_at TEXT,
      last_updated_at TEXT,
      pid INTEGER,
      owner_json TEXT,
      record_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS execution_events (
      event_id TEXT PRIMARY KEY,
      timestamp TEXT NOT NULL,
      event TEXT NOT NULL,
      execution_id TEXT NOT NULL,
      payload_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS execution_logs (
      execution_id TEXT NOT NULL,
      sequence INTEGER NOT NULL,
      timestamp TEXT NOT NULL,
      stream TEXT NOT NULL,
      text TEXT NOT NULL,
      chunk_json TEXT NOT NULL,
      PRIMARY KEY (execution_id, sequence)
    );
    CREATE INDEX IF NOT EXISTS idx_execution_logs_execution_sequence ON execution_logs (execution_id, sequence);
    CREATE TABLE IF NOT EXISTS server_errors (
      error_id TEXT PRIMARY KEY,
      timestamp TEXT NOT NULL,
      event TEXT NOT NULL,
      code TEXT,
      message TEXT,
      payload_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_server_errors_timestamp ON server_errors (timestamp);`);
    return {
      engine: "node:sqlite",
      db,
      upsert:
        db.prepare(`INSERT INTO executions (execution_id, status, started_at, last_updated_at, pid, owner_json, record_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(execution_id) DO UPDATE SET status=excluded.status, started_at=excluded.started_at, last_updated_at=excluded.last_updated_at, pid=excluded.pid, owner_json=excluded.owner_json, record_json=excluded.record_json`),
      eventInsert: db.prepare(
        `INSERT INTO execution_events (event_id, timestamp, event, execution_id, payload_json) VALUES (?, ?, ?, ?, ?)`,
      ),
      logInsert: db.prepare(
        `INSERT OR REPLACE INTO execution_logs (execution_id, sequence, timestamp, stream, text, chunk_json) VALUES (?, ?, ?, ?, ?, ?)`,
      ),
      logSelect: db.prepare(
        `SELECT chunk_json FROM execution_logs WHERE execution_id = ? AND sequence >= ? ORDER BY sequence ASC LIMIT ?`,
      ),
      logMaxSequence: db.prepare(
        `SELECT MAX(sequence) AS max_sequence FROM execution_logs WHERE execution_id = ?`,
      ),
      errorInsert: db.prepare(
        `INSERT INTO server_errors (error_id, timestamp, event, code, message, payload_json) VALUES (?, ?, ?, ?, ?, ?)`,
      ),
    };
  } catch (error) {
    if (CONFIG.executionStoreMode !== "auto")
      logServerError("node_sqlite_open_failed", error, {
        dbPath: CONFIG.executionDbPath,
      });
    return null;
  }
}

function executionStoreInfo() {
  const store = state.executionStore;
  if (!store) return { driver: "initializing", crossWorker: true };
  const executionCount = countExecutionRecordsSync(store.recordsDir);
  return {
    driver: store.driver,
    crossWorker: store.crossWorker !== false,
    executionCount,
    recordsDir: store.recordsDir,
    eventsPath: store.eventsPath,
    sqlitePath: store.sqlite ? CONFIG.executionDbPath : null,
  };
}

function countExecutionRecordsSync(recordsDir) {
  try {
    return fs.readdirSync(recordsDir).filter((name) => name.endsWith(".json"))
      .length;
  } catch {
    return null;
  }
}

function executionRecordPath(executionId) {
  return path.join(
    state.executionStore.recordsDir,
    `${safeExecutionId(executionId)}.json`,
  );
}

function toExecutionRecord(execution) {
  return {
    executionId: execution.executionId,
    traceId: execution.traceId ?? execution.executionId,
    command: execution.command,
    cwd: execution.cwd,
    status: execution.status,
    pid: execution.pid ?? null,
    exitCode: execution.exitCode ?? null,
    signal: execution.signal ?? null,
    startedAt: execution.startedAt,
    endedAt: execution.endedAt ?? null,
    lastUpdatedAt: execution.lastUpdatedAt ?? new Date().toISOString(),
    timeoutSeconds: execution.timeoutSeconds,
    owner: execution.owner ?? { ...PROCESS_OWNER },
    logPath: execution.logPath,
    logPathRelative: execution.logPath
      ? path.relative(CONFIG.workspaceRoot, execution.logPath)
      : null,
    errorMessage: execution.errorMessage ?? null,
    storeVersion: 1,
  };
}

async function persistExecution(execution, event = "updated") {
  const record = toExecutionRecord(execution);
  const executionId = record.executionId;
  const previous = executionPersistQueues.get(executionId) || Promise.resolve();
  const next = previous
    .catch(() => {})
    .then(() => persistExecutionRecord(record, event))
    .catch((error) =>
      logServerError("execution_persist_error", error, { executionId, event }),
    );
  executionPersistQueues.set(executionId, next);
  next
    .finally(() => {
      if (executionPersistQueues.get(executionId) === next)
        executionPersistQueues.delete(executionId);
    })
    .catch(() => {});
  return next;
}

async function persistExecutionRecord(record, event = "updated") {
  if (!state.executionStore) return;
  record.lastUpdatedAt = record.lastUpdatedAt || new Date().toISOString();
  await writeJsonAtomic(executionRecordPath(record.executionId), record);
  const ledgerEvent = {
    timestamp: new Date().toISOString(),
    event,
    executionId: record.executionId,
    status: record.status,
    pid: record.pid,
    owner: record.owner,
  };
  await fsp
    .appendFile(
      state.executionStore.eventsPath,
      stringifySafe(ledgerEvent) + "\n",
    )
    .catch((error) =>
      logServerError("execution_event_append_error", error, {
        executionId: record.executionId,
      }),
    );
  if (state.executionStore.sqlite) {
    try {
      state.executionStore.sqlite.upsert.run(
        record.executionId,
        record.status,
        record.startedAt ?? null,
        record.lastUpdatedAt ?? null,
        record.pid ?? null,
        stringifySafe(record.owner ?? null),
        stringifySafe(record),
      );
      state.executionStore.sqlite.eventInsert.run(
        crypto.randomUUID(),
        ledgerEvent.timestamp,
        event,
        record.executionId,
        stringifySafe(ledgerEvent),
      );
    } catch (error) {
      logServerError("execution_sqlite_write_error", error, {
        executionId: record.executionId,
      });
    }
  }
}

async function writeJsonAtomic(filePath, value) {
  await fsp.mkdir(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${crypto.randomUUID()}.tmp`;
  await fsp.writeFile(tmp, stringifySafe(value, 2), "utf8");
  await fsp.rename(tmp, filePath);
}

async function loadExecutionRecord(executionId) {
  const safeId = safeExecutionId(executionId);
  try {
    return JSON.parse(await fsp.readFile(executionRecordPath(safeId), "utf8"));
  } catch (error) {
    if (error?.code !== "ENOENT")
      logServerError("execution_record_read_error", error, {
        executionId: safeId,
      });
  }
  if (state.executionStore?.sqlite) {
    try {
      const row = state.executionStore.sqlite.db
        .prepare("SELECT record_json FROM executions WHERE execution_id = ?")
        .get(safeId);
      if (row?.record_json) return JSON.parse(row.record_json);
    } catch (error) {
      logServerError("execution_sqlite_read_error", error, {
        executionId: safeId,
      });
    }
  }
  return null;
}

async function listExecutionRecords({ limit = 50, status = null } = {}) {
  const files = await fsp
    .readdir(state.executionStore.recordsDir)
    .catch(() => []);
  const records = [];
  for (const file of files) {
    if (!file.endsWith(".json")) continue;
    try {
      const record = JSON.parse(
        await fsp.readFile(
          path.join(state.executionStore.recordsDir, file),
          "utf8",
        ),
      );
      const refreshed = await refreshExecutionRecord(record);
      if (!status || refreshed.status === status) records.push(refreshed);
    } catch (error) {
      logServerError("execution_record_list_read_error", error, { file });
    }
  }
  records.sort((a, b) =>
    String(b.lastUpdatedAt || b.startedAt || "").localeCompare(
      String(a.lastUpdatedAt || a.startedAt || ""),
    ),
  );
  return records.slice(0, limit);
}

async function refreshExecutionRecord(record) {
  if (
    ["running", "starting"].includes(record.status) &&
    record.pid &&
    !state.executions.has(record.executionId) &&
    !isPidAlive(record.pid)
  ) {
    record.status = "lost";
    record.endedAt = record.endedAt || new Date().toISOString();
    record.lastUpdatedAt = new Date().toISOString();
    record.errorMessage =
      record.errorMessage ||
      "Execution was marked lost because its stored PID is no longer alive.";
    await persistExecutionRecord(record, "recovered_lost");
  }
  return record;
}

function isPidAlive(pid) {
  try {
    process.kill(Number(pid), 0);
    return true;
  } catch (error) {
    return error?.code === "EPERM";
  }
}

async function handleRunCommand(req, res) {
  const body = await readJson(req);
  if (!body.command)
    throw Object.assign(new Error("command is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const target = resolveTargetPath({
    path: body.cwd || ".",
    mountId: body.mountId,
  });
  const execution = startExecution({
    command: String(body.command),
    cwd: target.absolutePath,
    timeoutSeconds: body.timeoutSeconds,
    env: arrayEnvToObject(body.env),
    stdin: body.stdin,
  });
  sendJson(res, 202, { ok: true, data: executionSummary(execution) });
}

async function handleListExecutions(req, res, url) {
  const limit = Math.min(
    Number(url.searchParams.get("limit") || 50),
    CONFIG.maxExecutionRecordsList,
  );
  const status = url.searchParams.get("status") || null;
  const executions = await listExecutionRecords({ limit, status });
  sendJson(res, 200, {
    ok: true,
    data: {
      store: executionStoreInfo(),
      count: executions.length,
      executions: executions.map(executionSummaryFromRecord),
    },
  });
}

function startExecution(input) {
  if (!CONFIG.disableCommandBlocklist) assertCommandAllowed(input.command);
  const executionId = crypto.randomUUID();
  const timeoutSeconds = Math.min(
    Number(input.timeoutSeconds || CONFIG.defaultTimeoutSeconds),
    CONFIG.maxTimeoutSeconds,
  );
  const logPath = path.join(
    CONFIG.workspaceRoot,
    ".sandbox",
    "logs",
    `${executionId}.ndjson`,
  );
  const now = new Date().toISOString();
  const execution = {
    executionId,
    traceId: executionId,
    command: input.command,
    cwd: input.cwd,
    status: "starting",
    pid: null,
    exitCode: null,
    signal: null,
    startedAt: now,
    endedAt: null,
    lastUpdatedAt: now,
    timeoutSeconds,
    logs: [],
    nextLogSequence: 0,
    logPath,
    child: null,
    owner: { ...PROCESS_OWNER },
    errorMessage: null,
  };
  state.executions.set(executionId, execution);
  void persistExecution(execution, "created");
  safeCall(
    "execution_start_log_failed",
    () =>
      appendLog(
        execution,
        "system",
        `Started: ${input.command}\nCWD: ${input.cwd}\nOwner: ${PROCESS_OWNER.hostname}:${PROCESS_OWNER.pid}${PROCESS_OWNER.workerId ? `:${PROCESS_OWNER.workerId}` : ""}\n`,
      ),
    { executionId },
  );

  let child;
  try {
    child = spawn("/bin/bash", ["-lc", input.command], {
      cwd: input.cwd,
      env: { ...process.env, ...input.env },
      stdio: ["pipe", "pipe", "pipe"],
      detached: process.platform !== "win32",
    });
  } catch (error) {
    execution.status = "failed";
    execution.errorMessage = error.message;
    execution.endedAt = new Date().toISOString();
    execution.lastUpdatedAt = execution.endedAt;
    safeCall(
      "execution_spawn_failed_log_failed",
      () => appendLog(execution, "system", `Spawn failed: ${error.message}\n`),
      { executionId },
    );
    void persistExecution(execution, "spawn_failed");
    return execution;
  }

  execution.child = child;
  execution.pid = child.pid;
  execution.status = "running";
  execution.lastUpdatedAt = new Date().toISOString();
  void persistExecution(execution, "running");

  child.stdin.on("error", (error) =>
    logServerError("execution_stdin_error", error, { executionId }),
  );
  child.stdout.on("error", (error) =>
    logServerError("execution_stdout_error", error, { executionId }),
  );
  child.stderr.on("error", (error) =>
    logServerError("execution_stderr_error", error, { executionId }),
  );

  if (input.stdin) {
    try {
      child.stdin.write(String(input.stdin));
      child.stdin.end();
    } catch (error) {
      safeCall(
        "execution_stdin_write_log_failed",
        () =>
          appendLog(
            execution,
            "system",
            `stdin write failed: ${error.message}\n`,
          ),
        { executionId },
      );
    }
  }

  child.stdout.on("data", (chunk) =>
    safeCall(
      "execution_stdout_data_handler_error",
      () => appendLog(execution, "stdout", chunk.toString()),
      { executionId },
    ),
  );
  child.stderr.on("data", (chunk) =>
    safeCall(
      "execution_stderr_data_handler_error",
      () => appendLog(execution, "stderr", chunk.toString()),
      { executionId },
    ),
  );
  child.on("error", (error) => {
    safeCall(
      "execution_process_error_handler_failed",
      () => {
        appendLog(execution, "system", `Process error: ${error.message}\n`);
        finishExecution(
          execution,
          { status: "failed", errorMessage: error.message },
          "process_error",
        );
      },
      { executionId },
    );
  });
  child.on("close", (code, signal) => {
    safeDetachedAsync(
      "execution_close_finalize_failed",
      () => finalizeExecutionClose(execution, code, signal),
      { executionId, code, signal },
    );
  });

  safeSetTimeout(
    () => {
      if (execution.status === "running") {
        appendLog(
          execution,
          "system",
          `Timed out after ${timeoutSeconds}s. Killing process tree.\n`,
        );
        finishExecution(execution, { status: "timed_out" }, "timeout");
        killExecutionProcess(execution, "SIGTERM");
        safeSetTimeout(
          () => killExecutionProcess(execution, "SIGKILL"),
          5000,
          "execution_timeout_sigkill_failed",
          { executionId },
        );
      }
    },
    timeoutSeconds * 1000,
    "execution_timeout_handler_failed",
    { executionId },
  );
  return execution;
}

async function finalizeExecutionClose(execution, code, signal) {
  try {
    const persisted = await loadExecutionRecord(execution.executionId).catch(
      () => null,
    );
    const preserved = ["cancelled", "timed_out", "lost"].includes(
      persisted?.status,
    )
      ? persisted.status
      : null;
    const terminalStatus =
      preserved ||
      (["cancelled", "timed_out", "lost"].includes(execution.status)
        ? execution.status
        : code === 0
          ? "succeeded"
          : "failed");
    appendLog(
      execution,
      "system",
      `Finished: status=${terminalStatus} exitCode=${code} signal=${signal ?? ""}\n`,
    );
    finishExecution(
      execution,
      { status: terminalStatus, exitCode: code, signal },
      "closed",
    );
  } catch (error) {
    logServerError("execution_finalize_close_error", error, {
      executionId: execution.executionId,
      code,
      signal,
    });
    try {
      execution.status =
        execution.status === "running" ? "failed" : execution.status;
      execution.errorMessage =
        execution.errorMessage || normalizeError(error).message;
      execution.endedAt = execution.endedAt || new Date().toISOString();
      execution.lastUpdatedAt = new Date().toISOString();
      await persistExecution(execution, "finalize_close_recovered");
    } catch (recoveryError) {
      logServerError("execution_finalize_close_recovery_error", recoveryError, {
        executionId: execution.executionId,
      });
    }
  }
}

function finishExecution(execution, patch = {}, event = "updated") {
  Object.assign(execution, patch);
  if (
    ["succeeded", "failed", "cancelled", "timed_out", "lost"].includes(
      execution.status,
    ) &&
    !execution.endedAt
  )
    execution.endedAt = new Date().toISOString();
  execution.lastUpdatedAt = new Date().toISOString();
  void persistExecution(execution, event);
}

function appendLog(execution, stream, text) {
  if (!execution.logPath)
    execution.logPath = path.join(
      CONFIG.workspaceRoot,
      ".sandbox",
      "logs",
      `${execution.executionId}.ndjson`,
    );
  const sequence = Number.isSafeInteger(execution.nextLogSequence)
    ? execution.nextLogSequence
    : Math.max(
        nextLogSequenceFromFile(execution.logPath, execution.logs),
        nextLogSequenceFromStore(execution.executionId),
      );
  execution.nextLogSequence = sequence + 1;
  const chunk = {
    sequence,
    timestamp: new Date().toISOString(),
    stream,
    text: redactSecrets(text),
  };
  if (!Array.isArray(execution.logs)) execution.logs = [];
  execution.logs.push(chunk);
  if (execution.logs.length > CONFIG.maxLogChunksPerExecution)
    execution.logs.shift();
  fsp
    .appendFile(execution.logPath, stringifySafe(chunk) + "\n")
    .catch((error) =>
      logServerError("execution_log_append_error", error, {
        executionId: execution.executionId,
      }),
    );
  safeCall(
    "execution_log_sqlite_persist_call_failed",
    () => persistExecutionLogChunk(execution.executionId, chunk),
    { executionId: execution.executionId, sequence },
  );
}

function persistExecutionLogChunk(executionId, chunk) {
  if (!state.executionStore?.sqlite?.logInsert) return;
  try {
    state.executionStore.sqlite.logInsert.run(
      executionId,
      chunk.sequence,
      chunk.timestamp,
      chunk.stream,
      chunk.text,
      stringifySafe(chunk),
    );
  } catch (error) {
    logServerError("execution_sqlite_log_write_error", error, {
      executionId,
      sequence: chunk.sequence,
    });
  }
}

function nextLogSequenceFromStore(executionId) {
  if (!state.executionStore?.sqlite?.logMaxSequence) return 0;
  try {
    const row = state.executionStore.sqlite.logMaxSequence.get(executionId);
    const max = Number(row?.max_sequence);
    return Number.isFinite(max) ? max + 1 : 0;
  } catch (error) {
    logServerError("execution_sqlite_log_sequence_error", error, {
      executionId,
    });
    return 0;
  }
}

function nextLogSequenceFromFile(logPath, logs = []) {
  if (Array.isArray(logs) && logs.length)
    return Number(logs.at(-1).sequence || 0) + 1;
  try {
    const text = fs.readFileSync(logPath, "utf8").trimEnd();
    if (!text) return 0;
    const last = JSON.parse(text.split(/\r?\n/).at(-1));
    return Number.isSafeInteger(last.sequence) ? last.sequence + 1 : 0;
  } catch {
    return 0;
  }
}

function executionSummary(execution) {
  return {
    ...executionSummaryFromRecord(execution),
    attachedToCurrentWorker: Boolean(execution.child),
    inMemory: state.executions.has(execution.executionId),
  };
}

function executionSummaryFromRecord(record) {
  return {
    executionId: record.executionId,
    traceId: record.traceId ?? record.executionId,
    command: record.command,
    cwd: record.cwd,
    status: record.status,
    pid: record.pid ?? null,
    exitCode: record.exitCode ?? null,
    signal: record.signal ?? null,
    startedAt: record.startedAt,
    endedAt: record.endedAt ?? null,
    lastUpdatedAt: record.lastUpdatedAt ?? null,
    timeoutSeconds: record.timeoutSeconds,
    owner: record.owner ?? null,
    storeDriver: executionStoreInfo().driver,
    logsUrl: `/v1/exec/${record.executionId}/logs`,
    logsStreamUrl: `/v1/exec/${record.executionId}/logs/stream`,
  };
}

async function handleGetExecution(req, res, pathname) {
  const execution = await getExecutionFromPath(pathname);
  sendJson(res, 200, { ok: true, data: executionSummary(execution) });
}

async function handleGetExecutionLogs(req, res, pathname, url) {
  const execution = await getExecutionFromPath(pathname);
  const cursor = Number(url.searchParams.get("cursor") || 0);
  const limit = Math.min(Number(url.searchParams.get("limit") || 500), 2000);
  const { chunks, nextCursor } = await getExecutionLogChunks(
    execution,
    cursor,
    limit,
  );
  sendJson(res, 200, {
    ok: true,
    data: {
      executionId: execution.executionId,
      status: execution.status,
      cursor,
      nextCursor,
      chunks,
    },
  });
}

async function handleStreamExecutionLogs(req, res, pathname, url) {
  const executionId = safeExecutionId(
    decodeURIComponent(pathname.split("/")[3] || ""),
  );
  if (
    !safeWriteHead(res, 200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache",
      connection: "keep-alive",
    })
  )
    return;
  let cursor = Number(url.searchParams.get("cursor") || 0);
  let closed = false;
  let busy = false;
  let timer;
  const closeStream = (error = null) => {
    closed = true;
    if (timer) clearInterval(timer);
    if (error)
      logServerError("execution_log_stream_close_error", error, {
        executionId,
      });
    safeEndResponse(res, error);
  };
  const tick = async () => {
    if (closed || busy) return;
    busy = true;
    try {
      const execution = await getExecutionById(executionId);
      const result = await getExecutionLogChunks(execution, cursor, 1000);
      for (const chunk of result.chunks) {
        cursor = chunk.sequence + 1;
        if (
          !safeWriteSse(res, "log", chunk, "execution_log_stream_write_error", {
            executionId,
          })
        ) {
          closeStream();
          return;
        }
      }
      if (
        !safeWriteSse(
          res,
          "status",
          executionSummary(execution),
          "execution_log_stream_write_error",
          { executionId },
        )
      ) {
        closeStream();
        return;
      }
      if (
        ["succeeded", "failed", "cancelled", "timed_out", "lost"].includes(
          execution.status,
        )
      )
        closeStream();
    } catch (error) {
      safeWriteSse(
        res,
        "error",
        normalizeError(error),
        "execution_log_stream_write_error",
        { executionId },
      );
      closeStream(error);
    } finally {
      busy = false;
    }
  };
  timer = safeSetInterval(
    () =>
      safeDetachedAsync("execution_log_stream_tick_failed", tick, {
        executionId,
      }),
    1000,
    "execution_log_stream_interval_failed",
    { executionId },
  );
  req.on("close", () => {
    closed = true;
    if (timer) clearInterval(timer);
  });
  res.on("error", (error) => closeStream(error));
  await tick();
}

async function handleWriteStdin(req, res, pathname) {
  const execution = await getExecutionFromPath(
    pathname.replace(/\/stdin$/, ""),
  );
  if (!execution.child || execution.status !== "running") {
    throw Object.assign(
      new Error(
        "Execution stdin is only available on the worker that owns a currently running child process.",
      ),
      { statusCode: 409, code: "STDIN_UNAVAILABLE_CROSS_WORKER" },
    );
  }
  const body = await readJson(req).catch(() => ({}));
  try {
    execution.child.stdin.write(String(body.text ?? ""));
    if (body.end === true) execution.child.stdin.end();
  } catch (error) {
    throw Object.assign(new Error(`stdin write failed: ${error.message}`), {
      statusCode: 500,
      code: "STDIN_WRITE_FAILED",
    });
  }
  sendJson(res, 200, { ok: true, data: { written: true } });
}

async function handleSignalExecution(req, res, pathname) {
  const execution = await getExecutionFromPath(
    pathname.replace(/\/signal$/, ""),
  );
  const body = await readJson(req).catch(() => ({}));
  const signal = body.signal || "SIGTERM";
  const signalled = killExecutionProcess(execution, signal);
  safeCall(
    "execution_signal_log_failed",
    () => appendLog(execution, "system", `Signal sent by API: ${signal}\n`),
    { executionId: execution.executionId, signal },
  );
  sendJson(res, 200, { ok: true, data: { signalled, signal } });
}

async function handleKillExecution(req, res, pathname) {
  const execution = await getExecutionFromPath(pathname);
  safeCall(
    "execution_cancel_log_failed",
    () => appendLog(execution, "system", "Cancelled by API.\n"),
    { executionId: execution.executionId },
  );
  safeCall(
    "execution_cancel_finish_failed",
    () =>
      finishExecution(execution, { status: "cancelled" }, "cancelled_by_api"),
    { executionId: execution.executionId },
  );
  const signalled = killExecutionProcess(execution, "SIGTERM");
  sendJson(res, 200, {
    ok: true,
    data: { ...executionSummary(execution), signalled },
  });
}

async function getExecutionFromPath(pathname) {
  const executionId = safeExecutionId(
    decodeURIComponent(pathname.split("/")[3] || ""),
  );
  return getExecutionById(executionId);
}

async function getExecutionById(executionId) {
  const inMemory = state.executions.get(executionId);
  if (inMemory) return inMemory;
  const record = await loadExecutionRecord(executionId);
  if (!record)
    throw Object.assign(new Error(`Unknown execution: ${executionId}`), {
      statusCode: 404,
      code: "UNKNOWN_EXECUTION",
    });
  const refreshed = await refreshExecutionRecord(record);
  return hydrateExecution(refreshed);
}

function hydrateExecution(record) {
  return {
    ...record,
    child: null,
    logs: [],
    nextLogSequence: Math.max(
      nextLogSequenceFromFile(record.logPath, []),
      nextLogSequenceFromStore(record.executionId),
    ),
  };
}

async function getExecutionLogChunks(execution, cursor, limit) {
  const sqliteResult = await readExecutionLogStore(
    execution.executionId,
    cursor,
    limit,
  );
  if (sqliteResult.found && sqliteResult.chunks.length) return sqliteResult;
  const fileResult = await readExecutionLogFile(
    execution.logPath,
    cursor,
    limit,
  );
  if (fileResult.found) return fileResult;
  if (sqliteResult.found) return sqliteResult;
  const chunks = (execution.logs || [])
    .filter((chunk) => chunk.sequence >= cursor)
    .slice(0, limit);
  const nextCursor = chunks.length ? chunks.at(-1).sequence + 1 : cursor;
  return { chunks, nextCursor, found: false };
}

async function readExecutionLogStore(executionId, cursor, limit) {
  if (!state.executionStore?.sqlite?.logSelect)
    return { chunks: [], nextCursor: cursor, found: false };
  try {
    const rows = state.executionStore.sqlite.logSelect.all(
      executionId,
      cursor,
      limit,
    );
    const chunks = [];
    let nextCursor = cursor;
    for (const row of rows) {
      try {
        const chunk = JSON.parse(row.chunk_json);
        chunks.push(chunk);
        nextCursor = chunk.sequence + 1;
      } catch {}
    }
    return { chunks, nextCursor, found: true };
  } catch (error) {
    logServerError("execution_sqlite_log_read_error", error, { executionId });
    return { chunks: [], nextCursor: cursor, found: false };
  }
}

async function readExecutionLogFile(logPath, cursor, limit) {
  const chunks = [];
  let nextCursor = cursor;
  if (!logPath) return { chunks, nextCursor, found: false };
  let text;
  try {
    text = await fsp.readFile(logPath, "utf8");
  } catch (error) {
    if (error?.code !== "ENOENT")
      logServerError("execution_log_read_error", error, { logPath });
    return { chunks, nextCursor, found: false };
  }
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let chunk;
    try {
      chunk = JSON.parse(line);
    } catch {
      continue;
    }
    if (chunk.sequence >= cursor) {
      chunks.push(chunk);
      nextCursor = chunk.sequence + 1;
      if (chunks.length >= limit) break;
    }
  }
  return { chunks, nextCursor, found: true };
}

function killExecutionProcess(execution, signal) {
  if (!execution.pid) return false;
  try {
    if (process.platform !== "win32")
      process.kill(-Number(execution.pid), signal);
    else
      execution.child?.kill?.(signal) ||
        process.kill(Number(execution.pid), signal);
    return true;
  } catch (error) {
    if (execution.child) {
      try {
        execution.child.kill(signal);
        return true;
      } catch {}
    }
    if (error?.code !== "ESRCH")
      logServerError("execution_signal_error", error, {
        executionId: execution.executionId,
        pid: execution.pid,
        signal,
      });
    return false;
  }
}

function safeExecutionId(executionId) {
  const value = String(executionId || "");
  if (!/^[A-Za-z0-9_.-]+$/.test(value))
    throw Object.assign(new Error("Invalid executionId"), {
      statusCode: 400,
      code: "BAD_EXECUTION_ID",
    });
  return value;
}

function arrayEnvToObject(env) {
  const out = {};
  if (!Array.isArray(env)) return out;
  for (const item of env) {
    if (!item?.name) continue;
    out[String(item.name)] = String(item.value ?? "");
  }
  return out;
}

function assertCommandAllowed(command) {
  const c = String(command);
  // rm -rf is intentionally allowed in v5.2.2 per user policy; keep escalation and credential-read blocks.
  const blocked = [
    /(^|[;&|`$()\s])sudo(\s|$)/,
    /(^|[;&|`$()\s])su(\s|$)/,
    /(^|[;&|`$()\s])doas(\s|$)/,
    /chmod\s+-R\s+777\s+\//,
    /cat\s+~\/\.ssh/,
    /cat\s+.*id_rsa/,
    /cat\s+.*id_ed25519/,
    /\/etc\/shadow/,
  ];
  for (const pattern of blocked) {
    if (pattern.test(c))
      throw new Error(`Command blocked by sandbox policy: ${pattern}`);
  }
}

function redactSecrets(text) {
  return String(text)
    .replace(
      /(OPENAI_API_KEY|GITHUB_TOKEN|NPM_TOKEN|SANDBOX_API_KEY|SANDBOX_RUNNER_TOKEN)=\S+/g,
      "$1=[REDACTED]",
    )
    .replace(
      /(Authorization:\s*Bearer\s+)[A-Za-z0-9._~+\/-]+=*/gi,
      "$1[REDACTED]",
    )
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
      "[REDACTED_PRIVATE_KEY]",
    );
}

async function handlePythonRun(req, res) {
  const body = await readJson(req);
  const target = resolveTargetPath({
    path: body.cwd || ".",
    mountId: body.mountId,
  });
  const scriptDir = path.join(target.absolutePath, ".sandbox", "python");
  await fsp.mkdir(scriptDir, { recursive: true });
  const scriptPath = path.join(scriptDir, `script-${crypto.randomUUID()}.py`);
  await fsp.writeFile(scriptPath, String(body.code || ""), "utf8");
  const python = body.python || "python3";
  const command = `${python} ${shellEscape(scriptPath)}`;
  const execution = startExecution({
    command,
    cwd: target.absolutePath,
    timeoutSeconds: body.timeoutSeconds || 300,
    env: arrayEnvToObject(body.env),
  });
  sendJson(res, 202, {
    ok: true,
    data: { ...executionSummary(execution), scriptPath },
  });
}

async function handleNodeInstall(req, res) {
  const body = await readJson(req).catch(() => ({}));
  const target = resolveTargetPath({
    path: body.cwd || ".",
    mountId: body.mountId,
  });
  const command = [
    "corepack enable || true",
    "if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile=false;",
    "elif [ -f yarn.lock ]; then yarn install;",
    "elif [ -f package-lock.json ]; then npm ci;",
    "else npm install; fi",
  ].join(" ");
  const execution = startExecution({
    command,
    cwd: target.absolutePath,
    timeoutSeconds: body.timeoutSeconds || 1800,
    env: arrayEnvToObject(body.env),
  });
  sendJson(res, 202, { ok: true, data: executionSummary(execution) });
}

async function handlePlaywrightScreenshot(req, res) {
  const body = await readJson(req);
  if (!body.url)
    throw Object.assign(new Error("url is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const target = resolveTargetPath({
    path: body.cwd || ".",
    mountId: body.mountId,
  });
  const outPath = resolveTargetPath({
    path: body.outputPath || "artifacts/playwright/screenshot.png",
    mountId: body.mountId,
  });
  await fsp.mkdir(path.dirname(outPath.absolutePath), { recursive: true });
  const fullPageFlag = body.fullPage === false ? "" : " --full-page";
  const browser = body.browser
    ? ` --browser=${shellEscape(String(body.browser))}`
    : "";
  const command = `npx -y playwright screenshot${fullPageFlag}${browser} ${shellEscape(String(body.url))} ${shellEscape(outPath.absolutePath)}`;
  const execution = startExecution({
    command,
    cwd: target.absolutePath,
    timeoutSeconds: body.timeoutSeconds || 300,
    env: arrayEnvToObject(body.env),
  });
  sendJson(res, 202, {
    ok: true,
    data: { ...executionSummary(execution), outputPath: outPath.relativePath },
  });
}

async function handlePlaywrightTest(req, res) {
  const body = await readJson(req).catch(() => ({}));
  const target = resolveTargetPath({
    path: body.cwd || ".",
    mountId: body.mountId,
  });
  const command = body.command || "npx playwright test --reporter=line";
  const execution = startExecution({
    command,
    cwd: target.absolutePath,
    timeoutSeconds: body.timeoutSeconds || 1800,
    env: arrayEnvToObject(body.env),
  });
  sendJson(res, 202, { ok: true, data: executionSummary(execution) });
}

async function handlePortsList(req, res) {
  const command =
    process.platform === "darwin"
      ? "lsof -nP -iTCP -sTCP:LISTEN || true"
      : "(ss -ltnp || netstat -ltnp || lsof -nP -iTCP -sTCP:LISTEN) 2>/dev/null || true";
  const execution = startExecution({
    command,
    cwd: CONFIG.workspaceRoot,
    timeoutSeconds: 30,
    env: {},
  });
  sendJson(res, 202, { ok: true, data: executionSummary(execution) });
}

async function handlePortWait(req, res) {
  const body = await readJson(req);
  const host = body.host || "127.0.0.1";
  const port = Number(body.port);
  if (!port)
    throw Object.assign(new Error("port is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const timeoutMs = Number(body.timeoutMs || 60000);
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await canConnect(host, port, 1000)) {
      sendJson(res, 200, { ok: true, data: { host, port, ready: true } });
      return;
    }
    await sleep(500);
  }
  sendJson(res, 408, {
    ok: false,
    error: { code: "PORT_NOT_READY", message: `${host}:${port} was not ready` },
  });
}

async function handlePortHttp(req, res) {
  const body = await readJson(req);
  if (!body.url)
    throw Object.assign(new Error("url is required"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const response = await fetch(String(body.url), {
    method: body.method || "GET",
    headers: sanitizeHeaders(body.headers),
    body: body.body ? String(body.body) : undefined,
  });
  const text = await response.text();
  sendJson(res, 200, {
    ok: true,
    data: {
      status: response.status,
      headers: Object.fromEntries(response.headers),
      text: text.slice(0, 200000),
    },
  });
}

async function handlePortProxy(req, res, pathname, url) {
  const match = pathname.match(/^\/v1\/ports\/(\d+)\/proxy(\/.*)?$/);
  if (!match)
    throw Object.assign(new Error("Invalid proxy path"), {
      statusCode: 400,
      code: "BAD_REQUEST",
    });
  const port = Number(match[1]);
  const proxyPath = match[2] || "/";
  const upstreamUrl = `http://127.0.0.1:${port}${proxyPath}${url.search}`;
  const headers = { ...req.headers };
  delete headers.host;
  const hasBody = !["GET", "HEAD"].includes(req.method || "GET");
  const response = await fetch(upstreamUrl, {
    method: req.method,
    headers,
    body: hasBody ? req : undefined,
    duplex: hasBody ? "half" : undefined,
  });
  res.writeHead(response.status, Object.fromEntries(response.headers));
  if (response.body) await pipeline(Readable.fromWeb(response.body), res);
  else res.end();
}

function canConnect(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (value) => {
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeoutMs);
    socket.on("connect", () => done(true));
    socket.on("timeout", () => done(false));
    socket.on("error", () => done(false));
  });
}

async function writeRequestToFile(req, filePath, maxBytes) {
  const out = fs.createWriteStream(filePath);
  const outError = makeStreamErrorTracker(
    out,
    "request_file_write_stream_error",
    { filePath },
  );
  const hash = crypto.createHash("sha256");
  let sizeBytes = 0;
  try {
    for await (const chunk of req) {
      sizeBytes += chunk.length;
      if (sizeBytes > maxBytes)
        throw Object.assign(new Error(`stream exceeds ${maxBytes} bytes`), {
          statusCode: 413,
          code: "STREAM_TOO_LARGE",
        });
      hash.update(chunk);
      if (!out.write(chunk)) {
        const drainError = await Promise.race([
          once(out, "drain").then(() => null),
          outError.promise,
        ]);
        if (drainError) throw drainError;
      }
    }
    out.end();
    const finishError = await Promise.race([
      once(out, "finish").then(() => null),
      outError.promise,
    ]);
    if (finishError) throw finishError;
    return { sizeBytes, sha256: hash.digest("hex") };
  } catch (error) {
    safeDestroy(out, error);
    await fsp.rm(filePath, { force: true }).catch(() => {});
    throw error;
  }
}

function hashMeter(maxBytes) {
  const hash = crypto.createHash("sha256");
  let sizeBytes = 0;
  let digested = false;
  let digest = null;
  const transform = new Transform({
    transform(chunk, encoding, callback) {
      sizeBytes += chunk.length;
      if (sizeBytes > maxBytes) {
        callback(
          Object.assign(new Error(`stream exceeds ${maxBytes} bytes`), {
            statusCode: 413,
            code: "STREAM_TOO_LARGE",
          }),
        );
        return;
      }
      hash.update(chunk);
      callback(null, chunk);
    },
  });
  transform.result = () => {
    if (!digested) {
      digest = hash.digest("hex");
      digested = true;
    }
    return { sizeBytes, sha256: digest };
  };
  return transform;
}

async function copyFileIntoWritable(filePath, writable, writableError = null) {
  const readable = fs.createReadStream(filePath);
  const readError = makeStreamErrorTracker(
    readable,
    "copy_file_read_stream_error",
    { filePath },
  );
  try {
    for await (const chunk of readable) {
      const pendingError = readError.error || writableError?.error;
      if (pendingError) throw pendingError;
      if (!writable.write(chunk)) {
        const drainError = await Promise.race([
          once(writable, "drain").then(() => null),
          writableError?.promise ?? Promise.resolve(null),
          readError.promise,
        ]);
        if (drainError) throw drainError;
      }
    }
  } finally {
    safeDestroy(readable);
  }
}

async function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  for await (const chunk of fs.createReadStream(filePath)) hash.update(chunk);
  return hash.digest("hex");
}

function shellEscape(value) {
  return "'" + String(value).replace(/'/g, "'\\''") + "'";
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runProcessWait(command, args, cwd, timeoutMs) {
  const result = await collectProcess(command, args, cwd, timeoutMs);
  if (result.exitCode !== 0)
    throw new Error(`${command} failed: ${result.stderr || result.stdout}`);
  return result;
}

async function collectProcess(command, args, cwd, timeoutMs) {
  return new Promise((resolve, reject) => {
    let child;
    let stdout = "";
    let stderr = "";
    let timer;
    let settled = false;
    const done = (kind, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (kind === "reject") reject(value);
      else resolve(value);
    };
    timer = safeSetTimeout(
      () => {
        safeCall(
          "collect_process_timeout_kill_failed",
          () => child?.kill?.("SIGKILL"),
          { command },
        );
        done("reject", new Error(`${command} timed out`));
      },
      timeoutMs,
      "collect_process_timeout_handler_failed",
      { command },
    );
    try {
      child = spawn(command, args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
    } catch (error) {
      done("reject", error);
      return;
    }
    child.stdout.on("data", (chunk) =>
      safeCall(
        "collect_process_stdout_handler_failed",
        () => {
          stdout += chunk.toString();
        },
        { command },
      ),
    );
    child.stderr.on("data", (chunk) =>
      safeCall(
        "collect_process_stderr_handler_failed",
        () => {
          stderr += chunk.toString();
        },
        { command },
      ),
    );
    child.stdout.on("error", (error) =>
      logServerError("collect_process_stdout_error", error, { command }),
    );
    child.stderr.on("error", (error) =>
      logServerError("collect_process_stderr_error", error, { command }),
    );
    child.on("error", (error) => done("reject", error));
    child.on("close", (exitCode) =>
      done("resolve", { exitCode, stdout, stderr }),
    );
  });
}
