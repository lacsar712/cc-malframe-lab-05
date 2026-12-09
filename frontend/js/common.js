window.MF = {
  tokenKey: "malframe_token",
  getToken() { try { return sessionStorage.getItem(this.tokenKey) || ""; } catch (_) { return ""; } },
  setToken(token) {
    try {
      if (token) sessionStorage.setItem(this.tokenKey, token);
      else sessionStorage.removeItem(this.tokenKey);
    } catch (_) {}
  },
  headers(extra) {
    const h = Object.assign({}, extra || {});
    const token = this.getToken();
    if (token) h["X-Malframe-Token"] = token;
    return h;
  },
  wireChrome() {
    const btn = document.getElementById("btn-logout");
    if (btn && !btn.dataset.bound) {
      btn.dataset.bound = "1";
      btn.onclick = async () => {
        try { await this.post("/api/logout", {}); } catch (_) {}
        this.setToken("");
        location.href = "/login";
      };
    }
    document.querySelectorAll("nav.mf-bottom a").forEach((a) => {
      if (location.pathname.endsWith(a.getAttribute("href"))) a.classList.add("active");
    });
  },
  chipForStatus(st) {
    const s = String(st || "");
    if (["失败", "截断", "坏魔数", "越界"].some((x) => s.includes(x))) return '<span class="chip warn">' + s + "</span>";
    if (["正式", "已签发", "已完成"].some((x) => s.includes(x))) return '<span class="chip ok">' + s + "</span>";
    return '<span class="chip">' + s + "</span>";
  },
  async boot(title) {
    this.wireChrome();
    let me = null;
    try { me = await this.get("/api/me"); } catch (_) { me = null; }
    if (!me || !me.user) { location.href = "/login"; return; }
    const banner = document.getElementById("session-banner");
    if (banner) banner.textContent = me.user.username + " · " + me.user.role + (title ? " · " + title : "");
    if (me.user.role !== "dispatcher") {
      document.querySelectorAll("[data-write-only]").forEach((el) => {
        el.style.opacity = .5;
        el.querySelectorAll("input,button,select,textarea").forEach(i => i.disabled = true);
      });
    }
    this.renderChainHint();
  },
  renderChainHint() {
    const box = document.getElementById("triage-hint");
    if (!box) return;
    this.get("/api/gate/triage").then((data) => {
      if (!data.items || !data.items.length) {
        box.innerHTML = '<span class="chip ok">当前无阻断提示</span>';
        return;
      }
      box.innerHTML = "<p class=\"muted\">共 " + data.count + " 条</p><ul>" +
        data.items.slice(0, 12).map(i => "<li>" + this.chipForStatus(i.kind) + " " + i.ref + " · " + i.text + "</li>").join("") +
        "</ul>";
    }).catch((e) => { box.textContent = e.message || String(e); });
  },
  renderReadiness(el, readiness) {
    if (!el || !readiness) return;
    el.innerHTML = "<p>" + (readiness.summary_zh || "") + "</p>" + (readiness.checks || []).map(c =>
      '<div class="chip ' + (c.ok ? "ok" : "warn") + '">' + c.title + ": " + (c.ok ? "可继续" : "阻断") + '</div> <span class="muted">' + c.detail + "</span><br/>"
    ).join("");
  },
  async get(url) {
    const r = await fetch(url, { credentials: "same-origin", headers: this.headers() });
    if (r.status === 401) { this.setToken(""); location.href = "/login"; throw new Error("未登录"); }
    return r.json();
  },
  async post(url, body) {
    const r = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify(body || {})
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const err = new Error(data.error || data.reason || ("HTTP " + r.status));
      err.data = data;
      err.status = r.status;
      throw err;
    }
    return data;
  },
  escapeHtml(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  },
  lockBadge(state, text) {
    const map = {
      oob_locked: ["badge-lock", "越界锁"],
      oob_shadow: ["badge-lock", "越界锁·影子摘要"],
      fake_green_blocked: ["badge-lock", "越界假绿·禁出报"],
      blocked_oob: ["badge-lock", "越界锁·禁候补"],
      verifiable: ["badge-go", "可核"],
      eligible_chain: ["badge-go", "候补可对账"],
      reportable: ["badge-go", "可出报候补"],
      open: ["badge-neutral", ""],
      dangling_arc: ["badge-warn", "断边·归档缺失"],
      dangling_chk: ["badge-warn", "断边·核验缺失"]
    };
    const pair = map[state] || ["badge-neutral", state || ""];
    const label = text || pair[1];
    return label ? '<span class="mf-badge ' + pair[0] + '">' + this.escapeHtml(label) + "</span>" : "";
  },
  renderLockTable(el, rows, cols) {
    if (!el) return;
    if (!rows || !rows.length) { el.innerHTML = '<p class="muted">暂无记录</p>'; return; }
    const head = cols.map((c) => "<th>" + this.escapeHtml(c.label) + "</th>").join("");
    const body = rows.map((r) => "<tr>" + cols.map((c) => {
      if (c.badge) return "<td>" + this.lockBadge(r[c.stateKey || "lock_state"], c.badge ? c.badge(r) : "") + "</td>";
      if (c.html) return "<td>" + c.html(r) + "</td>";
      let v = c.get ? c.get(r) : r[c.key];
      if (c.cls) return '<td class="' + c.cls(r) + '">' + this.escapeHtml(v) + "</td>";
      return "<td>" + this.escapeHtml(v) + "</td>";
    }).join("") + "</tr>").join("");
    el.innerHTML = '<table class="mini-table"><thead><tr>' + head + "</tr></thead><tbody>" + body + "</tbody></table>";
  },
  renderLedger(d) {
    if (!d) return;
    const $ = (id) => document.getElementById(id);
    const gate = d.gate || {};
    const mem = d.memory || {};
    const banner = $("gate-banner");
    if (banner) {
      banner.className = "gate-banner " + (d.ok ? "gate-ok" : "gate-bad");
      banner.innerHTML = d.ok
        ? "✓ 交卷闸通过：<b>页面对账</b>一致（红账 0）且 <b>内存红线</b>探针在线内（峰值 " +
          this.escapeHtml(mem.peak_rss_mb) + " MiB / 红线 " + this.escapeHtml(mem.red_line_mb) + " MiB）"
        : "✗ 交卷闸不放行：<b>页面对账</b>红账 " + this.escapeHtml(gate.red_mismatch_total) +
          " 条" + (gate.memory_ok ? "" : "；<b>内存红线</b>越界（峰值 " + this.escapeHtml(mem.peak_rss_mb) +
          " / " + this.escapeHtml(mem.red_line_mb) + " MiB）") +
          "。口径：" + this.escapeHtml((d.policy || {}).code || "ARC-OOB-HARD-LOCK-A");
    }
    const memLine = $("memory-redline-text");
    if (memLine) {
      const pct = Math.max(0, Math.min(100, (Number(mem.peak_rss_mb) || 0) / Math.max(1, Number(mem.red_line_mb) || 1) * 100));
      memLine.innerHTML =
        '峰值 <b class="' + (mem.within_red_line ? "mem-ok" : "mem-over") + '">' + this.escapeHtml(mem.peak_rss_mb) +
        " MiB</b> · 当前 RSS " + this.escapeHtml(mem.rss_mb) + " MiB · 红线 <b>" +
        this.escapeHtml(mem.red_line_mb) + " MiB</b> · 探针 " +
        (mem.within_red_line ? '<span class="mf-badge badge-go">未越红线</span>'
                             : '<span class="mf-badge badge-lock">越红线</span>') +
        '<div class="mem-bar"><div class="mem-fill ' + (mem.within_red_line ? "" : "over") +
        '" style="width:' + pct.toFixed(1) + '%"></div><div class="mem-redmark" style="left:100%"></div></div>';
    }
    const counts = d.counts || {};
    const cc = $("ledger-counts");
    if (cc) {
      const chips = [
        ["归档主行", counts.archives], ["越界锁档", counts.oob_arcs],
        ["校验摘要", counts.checksums], ["越界影子摘要", counts.shadow_checksums],
        ["对抗报告", counts.reports], ["越界假绿", counts.fake_green_reports],
        ["可出报候补", counts.report_candidates], ["重复单号", counts.duplicate_chk_extra_rows]
      ];
      cc.innerHTML = chips.map(([k, v]) =>
        '<span class="chip ' + ((k.indexOf("越界") >= 0 || k.indexOf("影子") >= 0 || k.indexOf("假绿") >= 0 || k.indexOf("重复") >= 0) && v ? "warn" : "ok") +
        '">' + k + " " + this.escapeHtml(v) + "</span>").join("") +
        '<p class="muted" style="margin:6px 0 0">对抗分账：正式分合计 ' +
        this.escapeHtml((d.score_ledger || {}).official_score_sum) +
        "（" + this.escapeHtml((d.score_ledger || {}).official_reports) + " 份）；已剔除越界污染分 " +
        this.escapeHtml((d.score_ledger || {}).polluted_oob_score_sum) +
        "（" + this.escapeHtml((d.score_ledger || {}).polluted_oob_reports) + " 份）。</p>";
    }
    const ob = $("oob-lock-box");
    if (ob) {
      const keys = d.oob_keys || [];
      if (!keys.length) ob.innerHTML = '<p class="muted">当前无 ARC-OOB 越界锁键；越界徽与可核徽无并写。</p>';
      else ob.innerHTML = '<table class="mini-table"><thead><tr><th>归档键</th><th>越界锁</th><th>核验拒因</th><th>校验边</th><th>报告边</th></tr></thead><tbody>' +
        keys.map((k) => "<tr><td class='mono'>" + this.escapeHtml(k.arc_no) + "</td><td>" +
          this.lockBadge("oob_locked", "越界锁") + "</td><td class='lock-reason'>" + this.escapeHtml(k.reason) +
          "</td><td>" + this.escapeHtml(k.checksum_edges) + "</td><td>" + this.escapeHtml(k.report_edges) + "</td></tr>").join("") +
        "</tbody></table>";
    }
    const cb = $("candidate-box");
    if (cb) {
      const ok = d.candidates || [];
      const blocked = d.shadow_checksums || [];
      const fake = d.fake_green_reports || [];
      let html = '<p class="muted">可出报候补（干净链，同锁口径 A）：' + (d.counts || {}).report_candidates + " 条，下列为最近 " + ok.length + " 条</p>";
      html += this.renderLockTableHtml(ok, [
        { label: "核验单号", key: "chk_no" }, { label: "归档键", key: "arc_no" },
        { label: "核验态", key: "chk_status" },
        { label: "徽", badge: true }
      ]);
      html += '<p class="muted" style="margin-top:10px">拦截 / 越界影子（永不亮可出报）：</p>';
      if (!blocked.length && !fake.length) html += '<p class="muted">无越界挂靠核验或假绿报告。</p>';
      html += blocked.map((s) => '<div class="recon-item"><b>' + this.escapeHtml(s.chk_no) +
        "</b> ← 归档 " + this.escapeHtml(s.arc_no) + " " + this.lockBadge("oob_shadow") +
        '<div class="lock-reason">核验拒因：' + this.escapeHtml(s.rejection_reason) + "</div></div>").join("");
      html += fake.map((g) => '<div class="recon-item"><b>' + this.escapeHtml(g.rpt_no) +
        "</b> / 核验 " + this.escapeHtml(g.chk_no) + " / 分 " + this.escapeHtml(g.score) +
        " " + this.lockBadge("fake_green_blocked") +
        '<div class="lock-reason">' + this.escapeHtml(g.rejection_reason) + "</div></div>").join("");
      cb.innerHTML = html;
    }
    const mb = $("mismatch-box");
    if (mb) {
      const ms = d.mismatches || [];
      if (!ms.length) mb.innerHTML = '<div class="recon-ok">✓ 账实一致：归档主行、校验挂靠边、报告候补边三方对得上；越界影子摘要未当正式。</div>';
      else mb.innerHTML = ms.map((m) => '<div class="recon-item"><span class="mf-badge badge-lock">' +
        this.escapeHtml(m.code) + "</span> <b>" + this.escapeHtml(m.arc_no || "") + " " +
        this.escapeHtml(m.chk_no || "") + " " + this.escapeHtml(m.rpt_no || "") + "</b><div>" +
        this.escapeHtml(m.detail) + "</div></div>").join("");
    }
  },
  renderLockTableHtml(rows, cols) {
    if (!rows || !rows.length) return '<p class="muted">暂无记录</p>';
    const head = cols.map((c) => "<th>" + this.escapeHtml(c.label) + "</th>").join("");
    const body = rows.map((r) => "<tr>" + cols.map((c) => {
      if (c.badge) return "<td>" + this.lockBadge(r.lock_state || "reportable") + "</td>";
      return "<td>" + this.escapeHtml(r[c.key]) + "</td>";
    }).join("") + "</tr>").join("");
    return '<table class="mini-table"><thead><tr>' + head + "</tr></thead><tbody>" + body + "</tbody></table>";
  },
  async loadLedger() {
    try {
      const d = await this.get("/api/ledger/reconcile?limit=200");
      this.renderLedger(d);
      return d;
    } catch (e) {
      const banner = document.getElementById("gate-banner");
      if (banner) {
        banner.className = "gate-banner gate-bad";
        banner.textContent = "对账门读取失败：" + (e.message || e);
      }
      return null;
    }
  },
  flash(msg, err) {
    const bar = document.getElementById("flash-bar");
    if (!bar) { alert(msg); return; }
    bar.classList.remove("hidden");
    bar.classList.toggle("err", !!err);
    bar.textContent = String(msg && msg.message ? msg.message : msg);
  },
  async api(method, url, body) {
    if (method === "GET") return this.get(url);
    const data = await this.post(url, body);
    if (data.token) this.setToken(data.token);
    return data;
  },
  renderTable(el, rows, prefer) {
    if (!el) return;
    if (!rows || !rows.length) { el.innerHTML = "<p class=\"muted\">暂无数据</p>"; return; }
    const keys = prefer && prefer.length ? [...new Set([...prefer, ...Object.keys(rows[0])])] : Object.keys(rows[0]);
    el.innerHTML = "<table><thead><tr>" + keys.map(k => "<th>" + k + "</th>").join("") + "</tr></thead><tbody>" +
      rows.map(r => "<tr>" + keys.map(k => {
        if (k === "status") return "<td>" + MF.chipForStatus(r[k]) + "</td>";
        return "<td>" + (r[k] ?? "") + "</td>";
      }).join("") + "</tr>").join("") + "</tbody></table>";
  }
};
MF.wireChrome();
