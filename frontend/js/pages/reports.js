/* 畸形字节流台 · 对抗报告（ARC-OOB 同锁 · 报告候补席） */
(function () {
  const api = "/api/reports";
  const title = "对抗报告";

  function renderRows(rows) {
    const el = document.getElementById("data-table");
    if (!rows || !rows.length) { el.innerHTML = '<p class="muted">暂无数据</p>'; return; }
    MF.renderLockTable(el, rows, [
      { label: "id", key: "id" },
      { label: "报告单号", key: "rpt_no" },
      { label: "核验单号", key: "chk_no" },
      { label: "归档键", key: "arc_no" },
      { label: "得分", key: "score" },
      { label: "裁定", html: (r) => MF.chipForStatus(r.verdict) },
      { label: "状态", html: (r) => MF.chipForStatus(r.status) },
      {
        label: "候补锁徽（可出报/假绿互斥）", stateKey: "lock_state",
        badge: (r) => r.badge_text || ""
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
      } catch (ex) {
        const d = (ex && ex.data) || {};
        if (d.code === "ARC_OOB_LOCK") {
          MF.flash("报告写口被越界锁拒绝：" + (d.reason || ex.message), true);
        } else {
          MF.flash(ex, true);
        }
        await MF.loadLedger();
      }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await MF.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        MF.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { MF.flash(ex, true); }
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
