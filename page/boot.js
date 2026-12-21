(async () => {
  const fallback = "http://127.0.0.1:43726/"
  let service = ""
  try {
    service = typeof magpie?.service === "string" ? magpie.service : ""
  } catch {}
  try {
    const options = await magpie?.options?.get?.()
    const port = Number(options?.pagePort)
    if (!service && Number.isInteger(port) && port > 0 && port < 65536) {
      service = "http://127.0.0.1:" + port + "/"
    }
  } catch {}
  const target = service || fallback
  const healthUrl = new URL("health", target).toString()
  try {
    const res = await fetch(healthUrl, { cache: "no-store", signal: AbortSignal.timeout(2000) })
    if (res.ok || res.status === 503) {
      location.replace(target)
      return
    }
  } catch {}
  const text = document.querySelector("p")
  if (text) {
    text.textContent = "无法连接到 Codex 中转页面服务（" + target + "）。请检查端口是否被占用，或稍后重试。"
  }
  const btn = document.createElement("button")
  btn.textContent = "重试连接"
  btn.style.cssText = "margin-top:8px;padding:6px 14px;cursor:pointer;"
  btn.onclick = () => location.reload()
  document.body.appendChild(btn)
})()
