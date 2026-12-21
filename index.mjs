import { startCodexRelayPage } from "./service.mjs"
import { ensureLocalRelay } from "./relay-entry.mjs"

export const CodexRelayPage = async (_ctx = {}, options = {}) => {
  await ensureLocalRelay(options)
  startCodexRelayPage(options)
  return {}
}
