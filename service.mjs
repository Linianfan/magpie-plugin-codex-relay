import { randomUUID, timingSafeEqual, createHash } from 'node:crypto'
import { ensureLocalRelay } from './relay-entry.mjs'
import { RELAY_PORT } from './relay/server.mjs'
import { DATA_DIR } from './relay/config.mjs'
import { createServer } from "node:http"
import { readFileSync, writeFileSync, mkdirSync, linkSync, renameSync, rmSync, statSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { isMainThread, threadId } from "node:worker_threads"

const root = dirname(fileURLToPath(import.meta.url))
const repairLeaseMs = 5000
function readToken(file) {
  try {
    const token = readFileSync(file, "utf8").trim()
    return /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(token) ? token : null
  } catch (error) {
    if (error.code !== "ENOENT") throw error
  }
}

function staleRepair(lock) {
  try {
    let owner
    try { owner = JSON.parse(readFileSync(lock, "utf8")) }
    catch (error) { if (!(error instanceof SyntaxError)) throw error }
    const leaseAt = Number(owner?.updatedAt ?? owner?.createdAt)
    if (Number.isFinite(leaseAt) && Date.now() - leaseAt >= repairLeaseMs) return true
    if (Number.isSafeInteger(owner?.pid) && owner.pid > 0) {
      try { process.kill(owner.pid, 0) }
      catch (error) { return error.code === "ESRCH" }
      return false
    }
    // Older hosts linked a raw candidate without any owner information.
    return Date.now() - statSync(lock).mtimeMs >= 5000
  } catch (error) {
    if (error.code !== "ENOENT") throw error
    return false
  }
}

function ownsRepair(lock, instanceId) {
  try {
    return JSON.parse(readFileSync(lock, "utf8"))?.instanceId === instanceId
  } catch {
    return false
  }
}

function loadPageToken(dir) {
  const file = join(dir, "page-token.txt")
  const saved = readToken(file)
  if (saved) return saved
  mkdirSync(dir, { recursive: true })
  const temp = file + "." + randomUUID() + ".tmp"
  const token = randomUUID()
  const instanceId = randomUUID()
  const createdAt = Date.now()
  try {
    writeFileSync(temp, token, { flag: "wx", mode: 0o600 })
    // A hard link publishes complete bytes only if the destination is still absent.
    try {
      linkSync(temp, file)
      return token
    } catch (error) {
      if (error.code !== "EEXIST") throw error
    }
    const winner = readToken(file)
    if (winner) return winner
    const owner = temp + ".owner"
    writeFileSync(owner, JSON.stringify({ pid: process.pid, threadId: isMainThread ? 0 : threadId, instanceId, createdAt, updatedAt: createdAt }), { flag: "wx", mode: 0o600 })
    const stale = []
    let repair = file + ".repair"
    try {
      for (;;) {
        try { linkSync(owner, repair); break }
        catch (error) {
          if (error.code !== "EEXIST") throw error
          const current = readToken(file)
          if (current) return current
          if (!staleRepair(repair)) return readToken(file)
          // Elect one successor before removing stale locks. A racing reaper
          // must never unlink the new owner's lock between check and commit.
          stale.push(repair)
          repair = file + ".repair." + stale.length
        }
      }
      const cleanupRepair = () => {
        if (ownsRepair(repair, instanceId)) rmSync(repair, { force: true })
      }
      process.once('exit', cleanupRepair)
      try {
        const current = readToken(file)
        if (current) return current
        if (!ownsRepair(repair, instanceId)) return readToken(file)
        try { renameSync(temp, file) }
        catch (error) {
          // A concurrent Windows reader can briefly deny replacement.
          if (["EPERM", "EACCES", "EBUSY"].includes(error.code)) return readToken(file)
          throw error
        }
        for (const lock of stale) rmSync(lock, { force: true })
        return token
      } finally {
        process.removeListener('exit', cleanupRepair)
        rmSync(repair, { force: true })
      }
    } finally { rmSync(owner, { force: true }) }
  } finally { rmSync(temp, { force: true }) }
}

function matchesToken(value, expected) {
  if (typeof value !== 'string' || value.length !== expected.length) return false
  const bytes = Buffer.from(value)
  return bytes.length === expected.length && timingSafeEqual(bytes, Buffer.from(expected))
}

async function confirmed(req, token) {
  if (!req.headers.origin || req.headers["content-type"] !== "text/plain" ||
      req.headers["content-length"] !== String(token.length)) return false
  const body = Buffer.alloc(token.length)
  let size = 0
  for await (const part of req) {
    if (size + part.length > body.length) return false
    body.set(part, size)
    size += part.length
  }
  return size === body.length && timingSafeEqual(body, Buffer.from(token))
}

const operations = new Map([
  ["/rest/release", "x-confirm-release"], ["/rest/remove", "x-confirm-rest"],
  ["/rest/mark", "x-confirm-rest"], ["/test/luna", "x-confirm-test"], ["/test/auto", "x-confirm-test"]
])
const defaultPort = 43726
const operationTimeoutMs = 25000
let running

function json(res, code, value) {
  res.writeHead(code, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  })
  res.end(JSON.stringify(value))
}

function operationError(res, error) {
  if (error.name === "TimeoutError" || error.name === "AbortError") {
    return json(res, 504, {error: "relay_timeout"})
  }
  json(res, 503, {error: "relay_unavailable"})
}

async function relay(path, options, init = {}) {
  await ensureLocalRelay(options)
  const response = await fetch("http://127.0.0.1:" + RELAY_PORT + path, {
    ...init,
    redirect: "error",
    signal: AbortSignal.timeout(4000),
  })
  return {status: response.status, body: await response.text()}
}

export function startCodexRelayPage(options = {}) {
  if (running?.server?.listening) return running
  const dir = typeof options.dataDir === "string" && options.dataDir || DATA_DIR
  let pageToken = loadPageToken(dir)
  let readOnly
  const requested = Number(options.pagePort)
  const port = Number.isInteger(requested) && requested>0 && requested<=65535 ? requested : defaultPort
  const server = createServer(async (req, res) => {
    try {
      await handle(req, res)
    } catch (error) {
      if (res.destroyed || res.writableEnded) return
      if (res.headersSent || req.aborted) return res.destroy()
      try { operationError(res, error) }
      catch { res.destroy() }
    }
  })
  async function handle(req, res) {
    const host = String(req.headers.host || "").toLowerCase()
    const actual = server.address()?.port
    const allowed = actual ? ["127.0.0.1:" + actual, "localhost:" + actual] : []
    if (!actual || !allowed.includes(host)) {
      json(res, 403, {error: "loopback_only"})
      return
    }
    const ownOrigins = actual
      ? new Set(["http://127.0.0.1:" + actual, "http://localhost:" + actual])
      : new Set()
    if (req.headers.origin !== undefined &&
        req.headers.origin !== "null" &&
        !ownOrigins.has(req.headers.origin)) {
      json(res, 403, {error: "navigation_only"})
      return
    }
    // A competing repair can still be in progress. Never serve its staging file.
    for (let i = 0; !pageToken && i < 50; i++) {
      await new Promise(resolve => setTimeout(resolve, 10))
      pageToken ||= i % 10 === 9 ? loadPageToken(dir) : readToken(join(dir, "page-token.txt"))
    }
    if (!pageToken) return json(res, 503, {error: "page_token_unavailable"})
    readOnly ??= createHash('sha256').update('relay-read:' + pageToken).digest('hex')
    let url
    try { url = new URL(req.url || "/", "http://127.0.0.1") }
    catch { return json(res,400,{error:"bad_path"}) }
    const path=url.pathname
    if (req.method === "POST" && (path === "/evaluation" || operations.has(path))) {
      if (!await confirmed(req, pageToken)) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
    }
    if (path === "/evaluation" && req.method === "POST") {
      try {
        const health = await relay("/health", options)
        if (health.status !== 200) return json(res,503,{error:"relay_not_ready"})
        const result = await relay("/evaluation", options, {
          method: "POST", headers: { origin: "http://127.0.0.1:" + RELAY_PORT,
            "sec-fetch-site": "same-origin", "x-confirm-evaluation": "run-six" }
        })
        const data = JSON.parse(result.body)
        if (result.status === 202 && data.accepted) return json(res,202,{accepted:true})
        if (result.status === 409) return json(res,409,{error:data.error?.code || "evaluation_running"})
        return json(res,503,{error:"relay_not_ready"})
      } catch (error) { return operationError(res, error) }
    }
    if (req.method === "POST" && operations.has(path)) {
      const payload = {}
      if (path === "/test/auto") {
        const enabled = url.searchParams.get("enabled")
        if (enabled !== "0" && enabled !== "1") return json(res,400,{error:"invalid_enabled"})
        payload.enabled = enabled === "1"
      } else {
        payload.id = url.searchParams.get("id") || ""
        if (!/^[a-f0-9]{6,12}$/.test(payload.id)) return json(res,400,{error:"invalid_id"})
        if (path === "/rest/release") {
          payload.force = url.searchParams.get("force") === "1"
          if (url.searchParams.has("retest")) payload.retest = url.searchParams.get("retest") === "1"
        }
      }
      try {
        await ensureLocalRelay(options)
        const response = await fetch("http://127.0.0.1:" + RELAY_PORT + path, {
          method:"POST", redirect:"error",
          headers:{"content-type":"application/json",[operations.get(path)]:"1"},
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(path === "/test/auto" ? 6000 : operationTimeoutMs)
        })
        const text = await response.text()
        res.writeHead(response.status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
        res.end(text)
      } catch (error) { operationError(res, error) }
      return
    }
    if (req.method!=="GET") return json(res,405,{error:"method_not_allowed"})
    if (path==="/" || path==="/index.html") {
      if (req.headers.origin!==undefined && !ownOrigins.has(req.headers.origin))
        return json(res,403,{error:"navigation_only"})
      let html
      try {html=readFileSync(join(root,"dashboard.html"),"utf8")}
      catch {return json(res,503,{error:"dashboard_unavailable"})}
      res.writeHead(200,{"content-type":"text/html; charset=utf-8","cache-control":"no-store",
        "referrer-policy":"no-referrer","x-content-type-options":"nosniff"})
      res.end(html.replace('name="relay-view" content=""','name="relay-view" content="'+pageToken+'"')
        .replace('name="relay-read" content=""','name="relay-read" content="'+readOnly+'"'))
      return
    }
    if (path==="/anime.umd.js") {
      let script
      try {script=readFileSync(join(root,"page","anime.umd.js"))}
      catch {return json(res,404,{error:"motion_unavailable"})}
      res.writeHead(200,{"content-type":"text/javascript; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
      res.end(script)
      return
    }
    const view = url.searchParams.get('view')
    if (req.headers.origin === "null" || view !== null) {
      if (req.headers.origin === "null") res.setHeader("access-control-allow-origin","null")
      if (!matchesToken(view, readOnly) && !matchesToken(view, pageToken)) return json(res,403,{error:"refresh_page"})
    }
    if (path==="/evaluation") {
      try {
        const result = await relay(path, options)
        if (result.status !== 200) return json(res,503,{error:"reports_unavailable"})
        return json(res,200,JSON.parse(result.body))
      }
      catch {return json(res,503,{error:"reports_unavailable"})}
    }
    if (path === "/stats" || path === "/health") {
      try {
        const result = await relay(path === "/health" ? "/stats" : path, options)
        res.writeHead(path === "/health" ? 200 : result.status, {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        })
        res.end(result.body)
      } catch {
        json(res, 503, {service: "magpie-relay", healthy: false, ready: false, error: "relay_unreachable"})
      }
      return
    }
    json(res, 404, {error: "not_found"})
  }
  server.unref?.()
  server.on("error", error => {
    if (running?.server !== server) return
    if (error.code !== 'EADDRINUSE') { console.warn('Relay page unavailable',error.code); return }
    const timer=setTimeout(()=>startCodexRelayPage(options),3000)
    timer.unref?.()
  })
  server.listen(port, "127.0.0.1")
  running = {server, port}
  return running
}
