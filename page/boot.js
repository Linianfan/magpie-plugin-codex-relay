(async () => {
  let target = "http://127.0.0.1:43726/"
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

  async function waitForBridge(value) {
    let timer
    try {
      return await Promise.race([value, new Promise(resolve => { timer = setTimeout(resolve, 1500) })])
    } finally {
      clearTimeout(timer)
    }
  }

  try { await waitForBridge(magpie?.ready) } catch {}
  let service
  try { service = magpie?.service } catch {}
  if (typeof service === "string" && service) {
    target = service
  } else {
    try {
      const options = await waitForBridge(magpie?.options?.get?.())
      const port = Number(options?.pagePort)
      if (Number.isInteger(port) && port > 0 && port < 65536) {
        target = "http://127.0.0.1:" + port + "/"
      }
    } catch {}
  }
  location.replace(target)
})()
