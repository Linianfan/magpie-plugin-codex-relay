import { join } from "node:path"
import { createRelay, RELAY_PORT } from "./relay/server.mjs"
import { DATA_DIR } from "./relay/config.mjs"

const port = RELAY_PORT
let running
let startingPromise
let takeoverTimer

async function relayAlreadyRunning() {
  try {
    const response = await fetch("http://127.0.0.1:" + port + "/stats", {
      signal: AbortSignal.timeout(800),
    })
    const data = await response.json()
    return response.ok && data?.service === "magpie-relay"
  } catch {
    return false
  }
}

export function ensureLocalRelay(options = {}) {
  if (running?.server?.listening) return Promise.resolve()
  startingPromise ??= startRelay(options).finally(() => { startingPromise = undefined })
  return startingPromise
}

async function startRelay(options) {
  if (await relayAlreadyRunning()) {
    // During plugin reload, the previous host process may exit shortly after the new one loads.
    // Re-check once after a brief grace period so this host takes over :3426 automatically.
    if (!takeoverTimer) {
      takeoverTimer = setTimeout(() => {
        takeoverTimer = undefined
        ensureLocalRelay(options).catch(() => {})
      }, 3000)
      takeoverTimer.unref?.()
    }
    return
  }
  const dataDir = typeof options.dataDir === "string" && options.dataDir || undefined
  const {server, pool} = createRelay({dataDir, cooldownFile: join(dataDir ?? DATA_DIR, "cooldown.json")})
  try {
    await new Promise((resolve, reject) => {
      const failed = error => {
        server.off("listening", listening)
        reject(error)
      }
      const listening = () => {
        server.off("error", failed)
        resolve()
      }
      server.once("error", failed)
      server.once("listening", listening)
      server.listen(port, "127.0.0.1")
    })
    if (!server.listening) throw new Error("relay_not_listening")
    // A plugin host may exit without closing its HTTP servers first.
    const flush = () => pool.flush()
    process.once("exit", flush)
    server.once("close", () => process.off("exit", flush))
    running = {server, pool}
  } catch (error) {
    server.close()
    throw error
  }
}
