import { randomUUID } from 'node:crypto'
import { reports } from './relay/reports.mjs'
import { runSuite } from './relay/evaluate.mjs'
import { ensureLocalRelay } from './relay-entry.mjs'
import { RELAY_PORT } from './relay/server.mjs'
import { DATA_DIR } from './relay/config.mjs'
import { createServer } from "node:http"
import { readFileSync, writeFileSync, mkdirSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

const root = dirname(fileURLToPath(import.meta.url))
const pageTokenFile = join(DATA_DIR, "page-token.txt")
function loadPageToken() {
  try {
    const saved = readFileSync(pageTokenFile, "utf8").trim()
    if (/^[0-9a-f-]{36}$/i.test(saved)) return saved
  } catch {}
  const token = randomUUID()
  try {
    mkdirSync(dirname(pageTokenFile), { recursive: true })
    writeFileSync(pageTokenFile, token, { mode: 0o600 })
  } catch {}
  return token
}
const pageToken = loadPageToken()
let evaluating = false
let lastError = ''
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

async function relay(path) {
  await ensureLocalRelay()
  const response = await fetch("http://127.0.0.1:" + RELAY_PORT + path, {
    redirect: "error",
    signal: AbortSignal.timeout(4000),
  })
  return {status: response.status, body: await response.text()}
}

export function startCodexRelayPage(options = {}) {
  if (running?.server?.listening) return running
  const requested = Number(options.pagePort)
  const port = Number.isInteger(requested) && requested>0 && requested<=65535 ? requested : defaultPort
  const server = createServer(async (req, res) => {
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
    let url
    try { url = new URL(req.url || "/", "http://127.0.0.1") }
    catch { return json(res,400,{error:"bad_path"}) }
    const path=url.pathname
    if (path === "/evaluation" && req.method === "POST") {
      if (req.headers["content-type"] !== "text/plain" || !req.headers.origin || req.headers["content-length"] !== "36")
        return json(res,403,{error:"confirmation_required"})
      let body=""
      for await (const part of req) body+=part.toString()
      if (body!==pageToken) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
      try {
        await ensureLocalRelay()
        const health = await relay("/health")
        if (health.status !== 200) return json(res,503,{error:"relay_not_ready"})
      } catch {
        return json(res,503,{error:"relay_unavailable"})
      }
      if (evaluating || reports().lockAt) return json(res,409,{error:"evaluation_running"})
      evaluating=true
      lastError=''
      runSuite('relay','high').catch(()=>{ lastError='evaluation_failed' }).finally(()=>{ evaluating=false })
      return json(res,202,{accepted:true})
    }
    if (path === "/rest/release" && req.method === "POST") {
      if (req.headers["content-type"] !== "text/plain" || !req.headers.origin || req.headers["content-length"] !== "36")
        return json(res,403,{error:"confirmation_required"})
      let body=""
      for await (const part of req) body+=part.toString()
      if (body!==pageToken) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
      const id=url.searchParams.get("id") || ""
      if (!/^[a-f0-9]{6,12}$/.test(id)) return json(res,400,{error:"invalid_id"})
      const force=url.searchParams.get("force")==="1"
      try {
        await ensureLocalRelay()
        const response = await fetch("http://127.0.0.1:" + RELAY_PORT + "/rest/release", {
          method:"POST", redirect:"error",
          headers:{"content-type":"application/json","x-confirm-release":"1"},
          body: JSON.stringify({id, force}),
          signal: AbortSignal.timeout(operationTimeoutMs)
        })
        const text=await response.text()
        res.writeHead(response.status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
        res.end(text)
      } catch (error) {
        operationError(res, error)
      }
      return
    }
    if (path === "/rest/remove" && req.method === "POST") {
      if (req.headers["content-type"] !== "text/plain" || !req.headers.origin || req.headers["content-length"] !== "36")
        return json(res,403,{error:"confirmation_required"})
      let body=""
      for await (const part of req) body+=part.toString()
      if (body!==pageToken) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
      const id=url.searchParams.get("id") || ""
      if (!/^[a-f0-9]{6,12}$/.test(id)) return json(res,400,{error:"invalid_id"})
      try {
        await ensureLocalRelay()
        const response = await fetch("http://127.0.0.1:" + RELAY_PORT + "/rest/remove", {
          method:"POST", redirect:"error",
          headers:{"content-type":"application/json","x-confirm-rest":"1"},
          body: JSON.stringify({id}),
          signal: AbortSignal.timeout(operationTimeoutMs)
        })
        const text=await response.text()
        res.writeHead(response.status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
        res.end(text)
      } catch (error) {
        operationError(res, error)
      }
      return
    }
    if (path === "/test/luna" && req.method === "POST") {
      if (req.headers["content-type"] !== "text/plain" || !req.headers.origin || req.headers["content-length"] !== "36")
        return json(res,403,{error:"confirmation_required"})
      let body=""
      for await (const part of req) body+=part.toString()
      if (body!==pageToken) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
      const id=url.searchParams.get("id") || ""
      if (!/^[a-f0-9]{6,12}$/.test(id)) return json(res,400,{error:"invalid_id"})
      try {
        await ensureLocalRelay()
        const response = await fetch("http://127.0.0.1:" + RELAY_PORT + "/test/luna", {
          method:"POST", redirect:"error",
          headers:{"content-type":"application/json","x-confirm-test":"1"},
          body: JSON.stringify({id}),
          signal: AbortSignal.timeout(operationTimeoutMs)
        })
        const text=await response.text()
        res.writeHead(response.status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
        res.end(text)
      } catch (error) {
        operationError(res, error)
      }
      return
    }
    if (path === "/rest/mark" && req.method === "POST") {
      if (req.headers["content-type"] !== "text/plain" || !req.headers.origin || req.headers["content-length"] !== "36")
        return json(res,403,{error:"confirmation_required"})
      let body=""
      for await (const part of req) body+=part.toString()
      if (body!==pageToken) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
      const id=url.searchParams.get("id") || ""
      if (!/^[a-f0-9]{6,12}$/.test(id)) return json(res,400,{error:"invalid_id"})
      try {
        await ensureLocalRelay()
        const response = await fetch("http://127.0.0.1:" + RELAY_PORT + "/rest/mark", {
          method:"POST", redirect:"error",
          headers:{"content-type":"application/json","x-confirm-rest":"1"},
          body: JSON.stringify({id}),
          signal: AbortSignal.timeout(operationTimeoutMs)
        })
        const text=await response.text()
        res.writeHead(response.status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
        res.end(text)
      } catch (error) {
        operationError(res, error)
      }
      return
    }
    if (path === "/test/auto" && req.method === "POST") {
      if (req.headers["content-type"] !== "text/plain" || !req.headers.origin || req.headers["content-length"] !== "36")
        return json(res,403,{error:"confirmation_required"})
      let body=""
      for await (const part of req) body+=part.toString()
      if (body!==pageToken) return json(res,403,{error:"confirmation_required"})
      if (req.headers.origin==="null") res.setHeader("access-control-allow-origin","null")
      const enabledParam=url.searchParams.get("enabled")
      if (enabledParam !== "0" && enabledParam !== "1") return json(res,400,{error:"invalid_enabled"})
      try {
        await ensureLocalRelay()
        const response = await fetch("http://127.0.0.1:" + RELAY_PORT + "/test/auto", {
          method:"POST", redirect:"error",
          headers:{"content-type":"application/json","x-confirm-test":"1"},
          body: JSON.stringify({enabled: enabledParam === "1"}),
          signal: AbortSignal.timeout(6000)
        })
        const text=await response.text()
        res.writeHead(response.status, {"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"})
        res.end(text)
      } catch (error) {
        operationError(res, error)
      }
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
      res.end(html.replace('name="relay-view" content=""','name="relay-view" content="'+pageToken+'"'))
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
    if (req.headers.origin==="null") {
      if (url.searchParams.get('view')!==pageToken) return json(res,403,{error:"refresh_page"})
      res.setHeader("access-control-allow-origin","null")
    }
    if (path==="/evaluation") {
      try {return json(res,200,{...reports(),running:evaluating,error:lastError})}
      catch {return json(res,503,{error:"reports_unavailable"})}
    }
    if (path === "/stats" || path === "/health") {
      try {
        const result = await relay(path === "/health" ? "/stats" : path)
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
  })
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
