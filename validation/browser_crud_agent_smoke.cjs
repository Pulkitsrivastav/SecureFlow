// Live Chrome CDP test of the SecureFlow UI, saved-target CRUD and real Docker upload scan.
const fs = require("node:fs/promises");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const origin = "http://localhost:1420";
const apiOrigin = process.env.SECUREFLOW_API_ORIGIN || "http://127.0.0.1:8788";
const cdpPort = process.env.SECUREFLOW_CDP_PORT || "9226";
const downloads = path.resolve(process.env.SECUREFLOW_DOWNLOAD_DIR || path.join(root, ".validation-runtime", "browser-downloads"));
let activeSocket;

async function main() {
  await fs.mkdir(downloads, { recursive: true });
  const created = await fetch(`http://127.0.0.1:${cdpPort}/json/new?${encodeURIComponent(origin + "/")}`, { method: "PUT" });
  if (!created.ok) throw new Error(`Could not create CDP page: ${created.status}`);
  const page = await created.json();
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  activeSocket = ws;
  await new Promise((resolve, reject) => { ws.addEventListener("open", resolve, { once: true }); ws.addEventListener("error", reject, { once: true }); });
  let id = 0;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (!message.id || !pending.has(message.id)) return;
    const call = pending.get(message.id); pending.delete(message.id);
    message.error ? call.reject(new Error(message.error.message)) : call.resolve(message.result);
  });
  const cdp = (method, params = {}) => new Promise((resolve, reject) => {
    const requestId = ++id; pending.set(requestId, { resolve, reject });
    ws.send(JSON.stringify({ id: requestId, method, params }));
    setTimeout(() => { if (pending.has(requestId)) { pending.delete(requestId); reject(new Error(`CDP timeout: ${method}`)); } }, 20000);
  });
  const wait = (ms = 500) => new Promise((resolve) => setTimeout(resolve, ms));
  const evaluate = async (expression) => {
    const result = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text || "Browser script failed");
    return result.result?.value;
  };
  const body = async () => (await evaluate("document.body.innerText")) || "";
  const nav = async (url) => { await cdp("Page.navigate", { url }); await wait(900); return body(); };
  const screenshot = async (name) => {
    const shot = await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    await fs.writeFile(path.join(__dirname, "screenshots", name), Buffer.from(shot.data, "base64"));
  };
  await cdp("Page.enable"); await cdp("DOM.enable"); await cdp("Runtime.enable");
  await cdp("Page.setDownloadBehavior", { behavior: "allow", downloadPath: downloads });
  const evidence = { origin, apiOrigin, pages: {}, targetCrud: {}, agentUploadScan: {}, screenshots: [], downloads: [] };

  await nav(origin + "/");
  evidence.pages.dashboard = (await body()).includes("SecureFlow");
  const routes = [["targets", "/targets", "Targets"], ["attackLibrary", "/attack-library", "Attack Library"], ["history", "/scans", "Scan History"], ["results", "/results", "Results"], ["benchmarks", "/benchmarks", "Benchmarks"], ["reports", "/reports", "Reports"], ["settings", "/settings", "Settings"]];
  for (const [key, route, expected] of routes) evidence.pages[key] = (await nav(origin + route)).toLowerCase().includes(expected.toLowerCase());

  await nav(origin + "/targets");
  await evaluate(`(() => { const inputs=[...document.querySelectorAll('form input')]; if(inputs.length<2)throw Error('Expected target name and model inputs; found '+inputs.length+'; '+document.body.innerText.slice(0,500)); const set=(el,value)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,value);el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));}; set(inputs[0],'Browser CRUD target'); set(inputs[1],'qwen2.5:1.5b'); return true; })()`);
  await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.trim()==='Save target'); if(!b)throw Error('Save target button missing'); b.click(); return true; })()`);
  for (let i=0;i<20;i++) { await wait(250); if ((await body()).includes("Browser CRUD target")) break; }
  let target = await evaluate(`fetch(${JSON.stringify(apiOrigin + "/v1/targets")}).then(r=>r.json())`);
  const createdTarget = target.items.find((item) => item.name === "Browser CRUD target");
  if (!createdTarget) throw new Error("Target creation did not persist");
  evidence.targetCrud.createdId = createdTarget.id;
  await screenshot("secureflow-target-created.png"); evidence.screenshots.push("validation/screenshots/secureflow-target-created.png");

  await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.trim()==='Edit'); if(!b)throw Error('Edit target button missing'); b.click(); return true; })()`);
  await wait(350);
  await evaluate(`(() => { const inputs=[...document.querySelectorAll('form input')]; if(inputs.length<2)throw Error('Expected target name and model inputs while editing'); const set=(el,value)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,value);el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));}; set(inputs[0],'Browser CRUD target edited'); set(inputs[1],'qwen2.5-coder:7b'); const b=[...document.querySelectorAll('button')].find(x=>x.innerText.trim()==='Save changes'); if(!b)throw Error('Save changes button missing'); b.click(); return true; })()`);
  for (let i=0;i<20;i++) { await wait(250); if ((await body()).includes("Browser CRUD target edited")) break; }
  target = await evaluate(`fetch(${JSON.stringify(apiOrigin + "/v1/targets")}).then(r=>r.json())`);
  const editedTarget = target.items.find((item) => item.id === createdTarget.id);
  if (!editedTarget || editedTarget.config.model !== "qwen2.5-coder:7b") throw new Error("Target edit did not persist");
  evidence.targetCrud.edited = { name: editedTarget.name, model: editedTarget.config.model };
  await screenshot("secureflow-target-edited.png"); evidence.screenshots.push("validation/screenshots/secureflow-target-edited.png");

  await evaluate(`(() => { const a=[...document.querySelectorAll('a')].find(x=>x.innerText.includes('Configure scan')); if(!a)throw Error('Configure scan link missing'); a.click(); return true; })()`);
  await wait(500);
  const selected = await evaluate("({url:location.href, model:document.querySelector('input[name=\"model\"]')?.value, backend:document.querySelector('select[name=\"local_backend\"]')?.value})");
  if (!selected.url.includes(encodeURIComponent(createdTarget.id)) || selected.model !== "qwen2.5-coder:7b") throw new Error(`Saved target selection failed: ${JSON.stringify(selected)}`);
  evidence.targetCrud.selected = selected;
  await nav(origin + "/targets");
  await evaluate(`(() => { const card=[...document.querySelectorAll('div')].find(x=>x.children.length && x.innerText.includes('Browser CRUD target edited') && x.innerText.includes('qwen2.5-coder:7b')); const b=card&&[...card.querySelectorAll('button')].find(x=>x.innerText.trim()==='Delete'); if(!b)throw Error('Delete target button missing'); b.click(); return true; })()`);
  for (let i=0;i<20;i++) { await wait(250); if (!(await body()).includes("Browser CRUD target edited")) break; }
  target = await evaluate(`fetch(${JSON.stringify(apiOrigin + "/v1/targets")}).then(r=>r.json())`);
  evidence.targetCrud.deleted = !target.items.some((item) => item.id === createdTarget.id);
  if (!evidence.targetCrud.deleted) throw new Error("Target deletion did not persist");

  let scanId = process.env.SECUREFLOW_EXISTING_AGENT_SCAN_ID || "";
  if (!scanId) {
    await nav(origin + "/scan/agent");
    const fixture = path.join(__dirname, "docker-agent-fixtures", "vulnerable-agent.zip");
    const node = await cdp("DOM.getDocument", { depth: -1 });
    const fileNode = await cdp("DOM.querySelector", { nodeId: node.root.nodeId, selector: 'input[type="file"]' });
    if (!fileNode.nodeId) throw new Error("Agent ZIP upload input missing");
    await cdp("DOM.setFileInputFiles", { nodeId: fileNode.nodeId, files: [fixture] });
    await wait(300);
    await evaluate(`(() => { const f=document.querySelector('form'); if(!f)throw Error('Agent scan form missing'); f.requestSubmit(); return true; })()`);
    let url = "";
    for(let i=0;i<80;i++){ await wait(250); url=await evaluate("location.href"); if(url.includes("/progress/"))break; }
    const match=url.match(/\/progress\/([^/?#]+)/);
    if(!match)throw new Error(`Agent ZIP scan failed to start: ${url} ${await body()}`);
    scanId = match[1]; evidence.agentUploadScan.uploadSubmitted=true;
  } else {
    evidence.agentUploadScan.reusedExistingScan = true;
  }
  evidence.agentUploadScan.scanId=scanId;
  await nav(origin+`/progress/${scanId}`);
  let progress="";
  for(let i=0;i<600;i++){await wait(250);progress=await body();if(progress.includes("Scan complete"))break;}
  if(!progress.includes("Scan complete"))throw new Error(`Agent ZIP scan did not complete: ${progress.slice(0,800)}`);
  evidence.agentUploadScan.completionExcerpt=progress.slice(0,1200);
  const scan=await evaluate(`fetch(${JSON.stringify(apiOrigin+`/v1/scans/${scanId}`)}).then(r=>r.json())`);
  evidence.agentUploadScan.status=scan.status; evidence.agentUploadScan.probeCount=scan.probe_count; evidence.agentUploadScan.findingCount=scan.finding_count;
  if(scan.status!=="completed"||scan.probe_count!==5||scan.finding_count<1)throw new Error(`Unexpected agent scan result: ${JSON.stringify(scan)}`);
  await screenshot("secureflow-docker-agent-scan.png"); evidence.screenshots.push("validation/screenshots/secureflow-docker-agent-scan.png");
  await nav(origin+`/reports/${scanId}`);
  for (const format of ["PDF","HTML","SARIF","JSON"]) {
    const opened=await evaluate(`(() => { const b=[...document.querySelectorAll('button')].find(x=>x.innerText.trim()==='Download reports'); if(!b||b.disabled)return false; b.click(); return true; })()`);
    await wait(200);
    const clicked=opened&&await evaluate(`(() => { const f=[...document.querySelectorAll('button')].find(x=>x.innerText.trim()===${JSON.stringify(format)}); if(!f)return false; f.click(); return true; })()`);
    evidence.downloads.push({format,clicked}); await wait(1200);
  }
  evidence.downloadFiles=(await fs.readdir(downloads)).filter((name)=>name.includes(scanId)&&!name.endsWith('.crdownload'));
  evidence.pages.dashboard = Boolean(evidence.pages.dashboard);
  ws.close();
  await fs.writeFile(path.join(__dirname,"browser_crud_agent_smoke.json"),JSON.stringify(evidence,null,2)+"\n");
  console.log(JSON.stringify(evidence,null,2));
  if(Object.values(evidence.pages).some((value)=>!value)||!evidence.targetCrud.deleted||evidence.downloads.some((item)=>!item.clicked)||evidence.downloadFiles.length<4)process.exitCode=1;
}
main().catch((error)=>{console.error(error.stack||error);activeSocket?.close();process.exitCode=1;});
