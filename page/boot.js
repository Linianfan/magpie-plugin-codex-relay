(async () => {
  const fallback = "http://127.0.0.1:43726/"
  try { await magpie?.ready } catch {}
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
  setTimeout(() => {
    const text = document.querySelector("p")
    if (text) {
      text.textContent = "无法连接到 Codex 中转页面服务（" + target + "）。请检查端口是否被占用，或稍后重试。"
    }
    if (!document.querySelector("button")) {
      const btn = document.createElement("button")
      btn.textContent = "重试连接"
      btn.style.cssText = "margin-top:8px;padding:6px 14px;cursor:pointer;"
      btn.onclick = () => location.replace(target)
      document.body.appendChild(btn)
    }
  }, 4000)
  location.replace(target)
})()
