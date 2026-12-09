/* 畸形字节流台 · 归档展开（ARC-OOB 三席同锁 · 归档席） */
(function () {
  const api = "/api/archives";
  const title = "归档展开";

  function renderRows(rows) {
    const el = document.getElementById("data-table");
    if (!rows || !rows.length) { el.innerHTML = '<p class="muted">暂无数据</p>'; return; }
    MF.renderLockTable(el, rows, [
      { label: "id", key: "id" },
      { label: "归档键 arc_no", key: "arc_no" },
      { label: "解压单", key: "job_no" },
      { label: "内层/深度", html: (r) => MF.escapeHtml(r.inner_count) + " / " + MF.escapeHtml(r.depth) },
      { label: "状态", html: (r) => MF.chipForStatus(r.status) },
      {
        label: "锁徽（互斥）", stateKey: "lock_state",
        badge: (r) => (r.oob_locked ? (r.badge_text || "越界锁") : "开放")
      },
      {
        label: "核验拒因 / 备注",
        html: (r) => r.oob_locked
          ? '<span class="lock-reason">' + MF.escapeHtml(r.oob_reason || r.note || "") + "</span>"
          : MF.escapeHtml(r.note || "")
      }
    ]);
  }

  async function refresh() {
    const rows = await MF.get(api);
    renderRows(rows.items || []);
    const sum = await MF.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
    await MF.loadLedger();
  }

  function probeRow(k, v) {
    return "<tr><th>" + MF.escapeHtml(k) + '</th><td class="mono">' + MF.escapeHtml(v == null ? "" : v) + "</td></tr>";
  }

  function renderOobResult(res) {
    const box = document.getElementById("oob-out");
    if (!box) return;
    const r = (res && res.result) || {};
    const p = r.probe || {};
    const cls = r.classification || {};
    const locked = !!p.oob;
    const arcVal = (document.getElementById("oob-arc").value || "").trim();
    box.className = "panel " + (locked ? "panel-reject" : "panel-ok");
    box.innerHTML =
      '<div class="panel-title">' +
      (locked ? MF.lockBadge("oob_locked", "越界锁") : MF.lockBadge("open", "判定未越界")) +
      ' <b>' + MF.escapeHtml(arcVal || "(未填键)") + "</b></div>" +
      '<div class="lock-reason">探针判定：' + MF.escapeHtml(p.reason || "") + "</div>" +
      '<table class="mini-table" style="margin-top:6px"><tbody>' +
      probeRow("包长 packet_len", p.packet_len) +
      probeRow("主读法 inner_off", p.inner_off) +
      probeRow("inner_len", p.inner_len) +
      probeRow("内层终点 end_off", p.end_off) +
      probeRow("codec 内核结论", p.codec_verdict ? (p.codec_verdict.status + " " + (p.codec_verdict.reason || "")) : "") +
      "</tbody></table>" +
      (r.archive ? '<p class="muted" style="margin:6px 0 0">归档主行已登记：status=' + MF.escapeHtml(r.archive.status) +
        "（id=" + MF.escapeHtml(r.archive.id) + "）</p>" : "") +
      (locked
        ? '<p class="lock-reason" style="margin-top:6px"><b>核验拒因：</b>' + MF.escapeHtml(cls.reason || p.reason) +
          "。该键已在归档列表 / 校验详情 / 报告候补三席同锁：禁止校验摘要落库，报告候补不得亮可出报；同键清界后亦不再提供再点核验口，纠正须更换 arc_no 重走链。</p>"
        : '<p class="recon-ok" style="margin-top:6px">内层切片落在包界之内，该键保持可推进态；最终锁态仍以归档主行状态/备注信号与对账门为准。</p>');
  }

  function bind() {
    MF.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => MF.flash(e, true));
    const lg = document.getElementById("btn-ledger-refresh");
    if (lg) lg.onclick = () => MF.loadLedger().catch((e) => MF.flash(e, true));
    document.getElementById("action-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await MF.post(api, body);
        MF.flash(title + "已写入", false);
        e.target.reset();
        await refresh();
      } catch (ex) { MF.flash(ex, true); }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await MF.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        MF.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { MF.flash(ex, true); }
    };

    const bp = document.getElementById("btn-probe");
    if (bp) bp.onclick = async () => {
      try {
        const hex = document.getElementById("probe-hex").value.trim();
        const out = await MF.post("/api/codec/expand_archive", { hex });
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
      } catch (ex) { MF.flash(ex, true); }
    };

    const bo = document.getElementById("btn-oob-check");
    if (bo) bo.onclick = async () => {
      const arc = document.getElementById("oob-arc").value.trim();
      const hex = document.getElementById("oob-hex").value.trim();
      const out = document.getElementById("oob-out");
      if (!arc) { MF.flash("请填写归档键 arc_no", true); return; }
      if (!hex) { MF.flash("请粘贴 NB 嵌套包 hex", true); return; }
      bo.disabled = true;
      try {
        const res = await MF.post("/api/archives/oob-check", { arc_no: arc, hex: hex });
        renderOobResult(res);
        const locked = !!(res.result && res.result.probe && res.result.probe.oob);
        MF.flash(locked ? "ARC-OOB 越界锁已登记：归档/校验/报告三席同锁" : "ARC-OOB 判定：内层未越界", !locked ? false : true);
        await refresh();
      } catch (ex) {
        const d = ex.data || {};
        if (out) {
          out.className = "panel panel-reject";
          out.innerHTML = '<div class="panel-title"><span class="mf-badge badge-lock">' +
            MF.escapeHtml(d.code || "ARC_OOB_CHECK_FAILED") + "</span> <b>判定失败</b></div>" +
            '<p class="lock-reason"><b>核验拒因：</b>' + MF.escapeHtml(d.reason || ex.message) + "</p>";
        }
        MF.flash(ex, true);
      } finally {
        bo.disabled = false;
      }
    };
  }
  function start() {
    bind();
    setTimeout(async () => {
      try { await MF.boot(title); await refresh(); }
      catch (e) { MF.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
