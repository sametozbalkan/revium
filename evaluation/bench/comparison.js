// Frozen comparison linked to snapshot 04, independent of the historical explorer.
function renderComparison() {
  const data = BENCH_DATA.comparison;
  if (!data) return;
  const s = histories.find(h => h.order === "04" && h.binary_sha256 === data.revium_sha256);
  const all = s.full_corpus.rows.map(r => ({...r, ...data.images[r.image].rows[r.va]}));
  const byId = id => document.getElementById(id);
  const isGap = r => r.status === "partial" && r.kuna.status === "exact" && r.ghidra.status === "exact";
  const isGuard = r => r.guard_tail;
  const isParent = r => r.ghidra.status === "parent";
  const count = (list, test) => list.filter(test).length;
  const exact = tool => r => r[tool].status === "exact";
  const large = all.filter(r => r.size > 256);
  const guards = all.filter(isGuard);
  const images = Object.values(data.images);
  const sum = (key, field) => Object.values(data.summary).reduce((n, im) => n + im.discovery[key][field], 0);
  const cost = (...keys) => {
    const samples = images.flatMap(im => keys.map(k => im.timings[k]));
    const seconds = samples.reduce((n, t) => n + (t.wall_ms ?? t.cold_wall_ms), 0) / 1000;
    return [seconds.toFixed(2) + " s", fmtMib(Math.max(...samples.map(t => t.peak_rss_mib)))];
  };
  const key = r => r.image + ":" + r.va;
  const stats = [
    ["Revium R4.18.3", "revium", r => r.status === "linked", "Linked C-like", "Discovery + 840 CLI processes", ...cost("revium_discovery", "revium_probes")],
    [data.kuna_version.replace(/^kuna/i, "Kuna"), "kuna", exact("kuna"), "C at entry", "Discovery + 2 address batches", ...cost("kuna_discovery", "kuna_batch")],
    ["Ghidra " + data.ghidra_version, "ghidra", exact("ghidra"), "C at entry", "2 headless imports with analysis", ...cost("ghidra_headless")]
  ];
  const breakdown = [
    ["Lua", r => r.image === "lua"], ["minigzip", r => r.image === "minigzip"],
    ["Original sample", r => r.selected], ["Outside sample", r => !r.selected],
    ["1–32 B", r => r.size <= 32], ["33–128 B", r => r.size > 32 && r.size <= 128],
    ["129–256 B", r => r.size > 128 && r.size <= 256], ["257–512 B", r => r.size > 256 && r.size <= 512],
    ["513+ B", r => r.size > 512], ["Guard call at end", isGuard]
  ];
  const metrics = (group, test) => `<td class="num mono">${count(group,test)}/${group.length}</td>`;
  const panel = byId("comparison");
  panel.innerHTML = `
    <div class="card-header">
      <div><h2 class="card-title">Three decompilers · 840 requested addresses</h2>
      <div class="card-subtitle">23 Dec 2026 · Snapshot 04 · Lua 5.4.7 and minigzip · Linux x86-64, GCC 13.3.0 -O2 · macOS arm64 host</div></div>
      <button class="tab-btn" id="compare-csv">Download comparison CSV</button>
    </div>
    <div class="table-wrap"><table><thead><tr><th>Engine</th><th class="num">Discovered</th><th class="num">Other starts</th><th>Output test</th><th class="num">All entries</th><th class="num">Over 256 B</th><th>Timed workflow</th><th class="num">Wall</th><th class="num">Peak RSS</th></tr></thead>
    <tbody>${stats.map(([name,id,test,what,scope,wall,rss]) => `<tr>
      <td><strong class="brand-${id}">${esc(name)}</strong></td>
      <td class="num mono">${sum(id,"matches")}/840</td>
      <td class="num mono">${sum(id,"unknown_stubs")}</td><td>${what}</td>
      ${metrics(all,test)}${metrics(large,test)}<td>${scope}</td><td class="num mono">${wall}</td><td class="num mono">${rss}</td>
    </tr>`).join("")}</tbody></table></div>
    <div class="card-body">
      <div class="compare-facts">
        <div><b>${count(all,isGap)}</b>Revium partial, both peers returned a separate body</div>
        <div><b>${count(large,isGap)} / ${large.length}</b>Same gap among functions over 256 bytes</div>
        <div><b>${count(guards, r => r.status === "partial")} / ${guards.length}</b>Revium partial when the symbol ends with a call to __stack_chk_fail</div>
      </div>
      <p>Discovery uses each initial catalog, including thunks. Ghidra matches ${sum("ghidra_non_thunk","matches")} starts without thunks, creates ${count(all,r=>r.ghidra.created)} entries on request and returns ${count(all,isParent)} parent bodies excluded from the exact count. Kuna supplies ${count(all,r=>!r.kuna.auto && exact("kuna")(r))} bodies beyond its initial matches.</p>
      <p class="card-subtitle">Output availability does not establish correctness. Other starts lie outside known symbol intervals. Time includes different work per tool. RSS is the maximum reported by the host timing wrapper, not a simultaneous process-tree total.</p>
      <details><summary>Breakdown by image, sample and symbol size</summary>
        <div class="table-wrap"><table><thead><tr><th>Group</th><th class="num">Revium linked</th><th class="num">Kuna exact</th><th class="num">Ghidra exact</th><th class="num">Peer gap</th></tr></thead>
        <tbody>${breakdown.map(([label,test]) => {
          const group = all.filter(test);
          return `<tr><td>${label}</td>${stats.map(row=>metrics(group,row[2])).join("")}${metrics(group,isGap)}</tr>`;
        }).join("")}</tbody></table></div>
      </details>
      <details><summary>How to read these results</summary>
        <p>Only stripped files and requested addresses went to the analyzers. Reference names and lengths below come from debug twins. Revium requires a Ready flow, C-like output and checked printed addresses. Kuna and Ghidra require successful, nonempty output at the requested entry. Parent bodies have their own label.</p>
        <p>Kuna auto selects aggressive mode for these files. ${count(all,r=>r.kuna.mapped>0)} outputs have line mappings and ${count(all,r=>r.kuna.outside.length)} map at least one address beyond the reference interval. Split cold paths can explain this. Kuna notes include transformations. Ghidra warning comments have a different meaning.</p>
        <p>The guard group uses the final five bytes of each reference interval to identify a direct call to the resolved guard import. With Kuna’s stackguard display transformation disabled, ${count(guards,r=>r.kuna.guard_visible_off)} of ${guards.length} show the import name. The control is excluded from timing. Compare lua_isnumber below.</p>
        <div class="mono">Kuna CLI SHA-256 · ${esc(data.kuna_sha256)}<br>Ghidra · ${esc(data.java)}</div>
      </details>
      <details><summary>Input credits and license notices</summary><pre style="white-space:pre-wrap">${esc(BENCH_DATA.notices)}</pre></details>
    </div>
    <div class="toolbar">
      <div class="toolbar-group">
        <input class="search-input" id="compare-search" type="search" placeholder="Function, address or reason" aria-label="Filter full comparison">
        <select class="select-input" id="compare-image" aria-label="Comparison image"><option value="">Both images</option><option>lua</option><option>minigzip</option></select>
        <select class="select-input" id="compare-filter" aria-label="Comparison outcome"></select>
        <span class="card-subtitle" id="compare-count" aria-live="polite"></span>
      </div>
      <div class="toolbar-group" id="compare-examples"></div>
    </div>
    <div class="compare-bar">
      <select class="select-input" id="compare-choice" aria-label="Reference function"></select>
      <div class="toolbar-group"><button class="tab-btn" id="compare-prev">Previous</button><button class="tab-btn" id="compare-next">Next</button></div>
    </div>
    <div class="card-body" id="compare-context"></div>
    <div id="compare-code"></div>`;
  const filters = [
    ["All entries", () => true], ["Revium partial, both peers exact", isGap],
    ["Over 256 B, Revium partial and peers exact", r=>r.size>256 && isGap(r)],
    ["Revium linked with unverified calls", r=>r.status==="linked" && r.unverified_internal_abi],
    ["Guard call at end", isGuard], ["Ghidra parent only", isParent],
    ["Kuna mapping outside symbol", r=>r.kuna.outside.length>0],
    ["Historical sample", r=>r.selected], ["All three at entry", r=>r.status==="linked" && exact("kuna")(r) && exact("ghidra")(r)]
  ];
  const filter = byId("compare-filter"), search = byId("compare-search"), image = byId("compare-image");
  const choice = byId("compare-choice"), prev = byId("compare-prev"), next = byId("compare-next");
  filters.forEach(([name,test],i) => filter.add(new Option(name+" ("+count(all,test)+")",i)));
  const hints = {
    lua_isnumber: "Trace the exit after the guard check. Toggle the Kuna control to see the retained branch.",
    math_exp: "Follow the double from the first call through exp to the final call. Check argument order separately.",
    zlibVersion: "Revium prints the numeric address. Both peers resolve the pointer to a string.",
    lua_warning: "Compare the tail call with the three source parameters. None of the three recovers the full declaration.",
    luaV_execute: "The largest reference function. Compare the control flow each tool can display."
  };
  let shown = [];
  function draw() {
    const index = choice.selectedIndex, r = shown[index];
    prev.disabled = index <= 0;
    next.disabled = index < 0 || index === shown.length-1;
    byId("compare-context").textContent = r ? (hints[r.name] || r.reason || "Compare the output against the bytes before relying on names or types.") : "No matching function. Try a different filter.";
    const panes = byId("compare-code");
    panes.replaceChildren();
    if (!r) return;
    for (const [name,id] of stats) {
      const tool = r[id], header = document.createElement("div");
      header.className = "pane-head brand-"+id;
      const status = id === "revium" ? r.status : tool.status === "parent" ? "parent "+tool.parent :
        tool.status !== "exact" ? tool.status : tool.auto ? "exact · discovered" : "exact · requested";
      header.innerHTML = `<strong>${esc(name)}</strong><span class="mono">${esc(status)}</span>`;
      const pane = document.createElement("div");
      const code = document.createElement("pre");
      const show = value => { code.innerHTML = value.split("\n").map(highlightC).join("\n"); code.scrollTop=0; };
      show(id === "revium" ? r.revium : tool.code || tool.error || "No output");
      const note = document.createElement("div");
      note.className = "card-subtitle";
      if (id === "revium") note.textContent = r.unverified_internal_abi ? "Includes unverified internal ABI" : r.reason || "Printed addresses checked";
      if (id === "ghidra") note.textContent = tool.warnings+" warning comments";
      if (id === "kuna") {
        note.textContent = tool.mapped+" mapped addresses · "+tool.outside.length+" outside interval";
        if (tool.guard_example) {
          const btn = document.createElement("button");
          btn.className = "copy-btn";
          btn.textContent = "Show guard";
          let control = false;
          btn.onclick = () => {
            control = !control;
            btn.textContent = control ? "Restore default" : "Show guard";
            show(control ? tool.guard_example : tool.code);
            note.textContent = control ? "Control · stackguard off" : tool.mapped+" mapped addresses · "+tool.outside.length+" outside interval";
          };
          header.append(btn);
        }
      }
      pane.append(header,note,code);
      panes.append(pane);
    }
  }
  function refresh(preferred) {
    const q = search.value.trim().toLowerCase();
    shown = all.filter(r => (!image.value || r.image === image.value) && filters[filter.selectedIndex][1](r)
      && [r.name,r.va,r.reason].join(" ").toLowerCase().includes(q));
    choice.replaceChildren(...shown.map(r => new Option(r.image+" · "+r.name+" · "+r.va+" · "+r.size+" B",key(r))));
    if (preferred && shown.some(r=>r.name===preferred)) choice.value=key(shown.find(r=>r.name===preferred));
    byId("compare-count").textContent = shown.length+" results";
    draw();
  }
  for (const name of Object.keys(hints)) {
    const btn=document.createElement("button");
    btn.className="tab-btn";
    btn.textContent=name;
    btn.onclick=()=>{ search.value=""; filter.selectedIndex=0; image.selectedIndex=0; refresh(name); };
    byId("compare-examples").append(btn);
  }
  prev.onclick=()=>{ choice.selectedIndex--; draw(); };
  next.onclick=()=>{ choice.selectedIndex++; draw(); };
  choice.onchange=draw;
  image.onchange=filter.onchange=search.oninput=()=>refresh();
  refresh("lua_isnumber");
  byId("compare-csv").onclick=()=>{
    const lines=["image,va,name,size,sample,revium,reason,unverified_internal_abi,kuna,kuna_auto,kuna_mapped,kuna_outside,ghidra,ghidra_auto,ghidra_created,ghidra_parent,ghidra_warnings,guard_tail,kuna_guard_changed,kuna_guard_visible_off"];
    for (const r of all) {
      const k = r.kuna, g = r.ghidra;
      lines.push([r.image,r.va,r.name,r.size,r.selected,r.status,r.reason,r.unverified_internal_abi,k.status,k.auto,k.mapped,k.outside.length,g.status,g.auto,g.created,g.parent,g.warnings,r.guard_tail,k.guard_changed,k.guard_visible_off]
        .map(v=>'"'+String(v??"").replace(/^(\s*[=+@-])/, "'$1").replace(/"/g,'""')+'"').join(","));
    }
    const a=document.createElement("a");
    a.download="revium-kuna-ghidra-840.csv";
    a.href=URL.createObjectURL(new Blob([lines.join("\r\n")],{type:"text/csv;charset=utf-8"}));
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
}
