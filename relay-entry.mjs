import { readFileSync, writeFileSync, renameSync, mkdirSync } from "node:fs"
import { dirname, join } from "node:path"
import { createRelay, RELAY_PORT } from "./relay/server.mjs"
import { DATA_DIR } from "./relay/config.mjs"
import { Pool } from "./relay/pool.mjs"

const port = RELAY_PORT
let running
let takeoverTimer

async function relayAlreadyRunning() {
  try {
    const response = await fetch("http://127.0.0.1:" + port + "/stats", {
      signal: AbortSignal.timeout(800),
    })
    const data = await response.json()
    return data?.service === "magpie-relay"
  } catch {
    return false
  }
}

export async function ensureLocalRelay(options = {}) {
  if (running?.server?.listening) return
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
  const dataDir = typeof options.dataDir === "string" && options.dataDir ? options.dataDir : DATA_DIR
  const cooldown = join(dataDir, "cooldown.json")
  let restored = {}
  try {
    restored = JSON.parse(readFileSync(cooldown, "utf8"))
  } catch (error) {
    if (error.code !== "ENOENT") throw error
  }
  const temp = `${cooldown}.${process.pid}.tmp`
  const pool = new Pool({
    restored,
    save: state => {
      try {
        mkdirSync(dirname(cooldown), { recursive: true })
        writeFileSync(temp, JSON.stringify(state))
        renameSync(temp, cooldown)
      } catch {}
    },
  })
  const {server} = createRelay({pool})
  server.listen(port, "127.0.0.1")
  running = {server, pool}
  await new Promise((resolve, reject) => {
    if (server.listening) return resolve()
    server.once("listening", resolve)
    server.once("error", reject)
  })
}
