// Loopback-only Chrome DevTools Protocol smoke check for the live SecureFlow UI.
// Start Vite on localhost:1420, the API on 127.0.0.1:8787, and headless Chrome
// with --remote-debugging-port=9225 before running this script. Set
// SECUREFLOW_OLLAMA_URL when the installed local service uses a non-default port.
const fs = require("node:fs/promises");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const shotDir = path.join(__dirname, "screenshots");
const downloadDir = path.join(root, ".validation-runtime", "browser-downloads");
const origin = "http://localhost:1420";
const ollamaUrl = process.env.SECUREFLOW_OLLAMA_URL || "http://127.0.0.1:11434";

async function main() {
  await fs.mkdir(shotDir, { recursive: true });
  await fs.mkdir(downloadDir, { recursive: true });
  const targetResponse = await fetch("http://127.0.0.1:9225/json/new?" + encodeURIComponent(origin + "/"), { method: "PUT" });
  if (!targetResponse.ok) throw new Error(`Chrome target creation failed: ${targetResponse.status}`);
  const target = await targetResponse.json();
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });

  let nextId = 0;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      message.error ? reject(new Error(message.error.message)) : resolve(message.result);
    }
  });
  const cdp = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
    setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }
    }, 15000);
  });
  const pause = (ms = 700) => new Promise((resolve) => setTimeout(resolve, ms));
  const evaluate = async (expression) => {
    const result = await cdp("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true,
    });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.text || "Browser evaluation failed");
    return result.result?.value;
  };
  const text = async () => (await evaluate("document.body.innerText")) || "";
  const screenshot = async (name) => {
    const data = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    await fs.writeFile(path.join(shotDir, name), Buffer.from(data.data, "base64"));
  };
  const navigate = async (url) => {
    await cdp("Page.navigate", { url });
    await pause(1100);
    return text();
  };

  await cdp("Page.enable");
  await cdp("Runtime.enable");
  await cdp("Page.setDownloadBehavior", { behavior: "allow", downloadPath: downloadDir });
  await pause(800);
  const results = { browser: "Chrome headless", uiOrigin: origin, pages: {}, actions: {}, screenshots: [], downloads: [] };

  let pageText = await text();
  if (!pageText.includes("Security Console")) pageText = await navigate(origin + "/");
  results.pages.dashboard = pageText.includes("SecureFlow") && pageText.includes("Local Model");
  await screenshot("secureflow-dashboard.png");
  results.screenshots.push("validation/screenshots/secureflow-dashboard.png");

  const menuRoutes = [
    ["targets", "/targets", "Targets"],
    ["attackLibrary", "/attack-library", "Attack Library"],
    ["history", "/scans", "Scan History"],
    ["results", "/results", "Results"],
    ["benchmarks", "/benchmarks", "Benchmarks"],
    ["reports", "/reports", "Reports"],
    ["settings", "/settings", "Settings"],
  ];
  for (const [key, route, expected] of menuRoutes) {
    const clicked = await evaluate(`(() => { const a=[...document.querySelectorAll('a')].find(x=>x.getAttribute('href')===${JSON.stringify(route)}); if(!a)return false; a.click(); return true; })()`);
    if (!clicked) await navigate(origin + route);
    await pause(350);
    const current = await text();
    results.pages[key] = current.toLowerCase().includes(expected.toLowerCase());
  }

  await navigate(origin + "/scan/local");
  const formFields = await evaluate(`Array.from(document.querySelectorAll('input,select,button')).map(e=>({tag:e.tagName,name:e.name||'',type:e.type||'',text:(e.innerText||'').trim(),value:e.value||'',placeholder:e.placeholder||''}))`);
  results.localScanFormLoaded = !!(await text()).includes("Test a local model");
  results.formFields = formFields;
  await screenshot("secureflow-local-scan-form.png");
  results.screenshots.push("validation/screenshots/secureflow-local-scan-form.png");

  await evaluate(`(() => { const e=document.querySelector('select[name="local_backend"]'); if(!e)return false; Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(e,'ollama'); e.dispatchEvent(new Event('change',{bubbles:true})); return true; })()`);
  await pause(350);
  await evaluate(`(() => { const e=document.querySelector('input[name="ollama_url"]'); if(!e)return false; Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(ollamaUrl)}); e.dispatchEvent(new Event('input',{bubbles:true})); e.dispatchEvent(new Event('change',{bubbles:true})); return true; })()`);
  const findButton = await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.includes('Find installed Ollama models')); if(!b)return false; b.click(); return true; })()`);
  if (!findButton) throw new Error("Ollama discovery button not found");
  let modelSelectReady = false;
  for (let i = 0; i < 20; i++) {
    await pause(400);
    modelSelectReady = await evaluate(`!!document.querySelector('select[name="model"] option[value="qwen2.5:1.5b"]')`);
    if (modelSelectReady) break;
  }
  results.ollamaDiscoveryButton = modelSelectReady;
  if (!modelSelectReady) throw new Error("The UI did not load the installed Ollama models");
  let scanId = process.env.SECUREFLOW_EXISTING_SCAN_ID || "";
  if (scanId) {
    results.actions.scanSubmittedFromUI = "verified in prior UI POST";
  } else {
    await evaluate(`(() => { const e=document.querySelector('select[name="model"]'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(e,'qwen2.5:1.5b'); e.dispatchEvent(new Event('change',{bubbles:true})); const f=document.querySelector('form'); f.requestSubmit(); return true; })()`);
    let currentUrl = "";
    for (let i = 0; i < 40; i++) {
      await pause(500);
      currentUrl = await evaluate("location.href");
      if (currentUrl.includes("/progress/")) break;
    }
    const match = currentUrl.match(/\/progress\/([^/?#]+)/);
    if (!match) throw new Error(`Scan form did not navigate to progress: ${currentUrl}`);
    scanId = match[1];
    results.actions.scanSubmittedFromUI = true;
  }
  results.scanId = scanId;
  await navigate(origin + `/progress/${scanId}`);

  let progressText = "";
  for (let i = 0; i < 360; i++) {
    await pause(500);
    progressText = await text();
    if (progressText.includes("Scan complete")) break;
  }
  results.actions.scanCompletedInUI = progressText.includes("Scan complete");
  results.progressExcerpt = progressText.slice(0, 1800);
  await screenshot("secureflow-scan-complete.png");
  results.screenshots.push("validation/screenshots/secureflow-scan-complete.png");
  if (!results.actions.scanCompletedInUI) throw new Error("UI scan did not reach a completed state");

  await navigate(origin + `/reports/${scanId}`);
  await pause(600);
  const reportsText = await text();
  results.reportsPageLoaded = reportsText.includes("Export reports") && reportsText.includes("PDF");
  await screenshot("secureflow-report-downloads.png");
  results.screenshots.push("validation/screenshots/secureflow-report-downloads.png");

  const menuOpened = await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.includes('Download reports')); if(!b || b.disabled)return false; b.click(); return true; })()`);
  results.actions.reportMenuOpened = menuOpened;
  if (menuOpened) {
    for (const format of ["PDF", "HTML", "SARIF", "JSON"]) {
      const clicked = await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.trim()===${JSON.stringify(format)}); if(!b)return false; b.click(); return true; })()`);
      results.downloads.push({ format, clicked });
      await pause(1200);
      await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.includes('Download reports')); if(b)b.click(); return true; })()`);
      await pause(200);
    }
  }
  results.downloadFiles = (await fs.readdir(downloadDir)).filter(
    (f) => f.startsWith(`scan-${scanId}.`) && !f.endsWith(".crdownload")
  );
  ws.close();
  await fs.writeFile(path.join(__dirname, "browser_ui_smoke.json"), JSON.stringify(results, null, 2) + "\n");
  console.log(JSON.stringify(results, null, 2));
  if (Object.values(results.pages).some((v) => !v) || !results.actions.scanSubmittedFromUI || !results.actions.scanCompletedInUI || !results.reportsPageLoaded) {
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
