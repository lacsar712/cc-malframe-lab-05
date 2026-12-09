/* 畸形字节流台 · 校验和核验（ARC-OOB 同锁 · 校验席） */
(function () {
  const api = "/api/checksums";
  const title = "校验和核验";
  const LOCK_CODE = "ARC_OOB_LOCK";

  function renderRows(rows) {
    const el = document.getElementById("data-table");
    if (!rows || !rows.length) { el.innerHTML = '<p class="muted">暂无数据</p>'; return; }
    MF.renderLockTable(el, rows, [
      { label: "id", key: "id" },
      { label: "核验单号", key: "chk_no" },
      { label: "归档键", key: "arc_no" },
      { label: "算法", key: "algo" },
      { label: "状态", html: (r) => MF.chipForStatus(r.status) },
      {
        label: "锁徽（越界/可核互斥）", stateKey: "lock_state",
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

  function kvTable(pairs) {
    return '<table class="mini-table" style="margin-top:6px"><tbody>' + pairs.map(([k, v]) =>
      "<tr><th>" + MF.escapeHtml(k) + '</th><td class="mono">' + MF.escapeHtml(v == null ? "" : v) + "</td></tr>"
    ).join("") + "</tbody></table>";
  }

  function renderVerifyOk(res, body) {
    const out = document.getElementById("verify-out");
    const it = res.item || {};
    const v = res.verify || null;
    out.className = "panel panel-ok";
    out.innerHTML =
      '<div class="panel-title">' +
      MF.lockBadge("verifiable", it.badge_text || "可核") +
      " 核验落库成功" + (it.idempotent_replay ? ' <span class="chip ok">幂等回放·同一行</span>' : "") +
      "</div>" +
      kvTable([
        ["chk_no", it.chk_no || body.chk_no],
        ["arc_no", it.arc_no || body.arc_no],
        ["status", it.status || ""],
        ["got_hex", it.got_hex || (v && v.digest) || ""],
        ["摘要实算", v ? (v.status + (v.reason ? "｜" + v.reason : "")) : "未提供载荷，按手填摘要写入"],
        ["主行 id", it.id]
      ]);
  }

  function renderVerifyReject(ex) {
    const out = document.getElementById("verify-out");
    const d = (ex && ex.data) || {};
    out.className = "panel panel-reject";
    out.innerHTML =
      '<div class="panel-title"><span class="mf-badge badge-lock">' +
      MF.escapeHtml(d.code || LOCK_CODE) + "</span> <b>核验落库被越界锁拒绝</b></div>" +
      '<p class="lock-reason" style="margin:6px 0"><b>核验拒因：</b>' +
      MF.escapeHtml(d.reason || ex.message || "ARC-OOB 越界锁") + "</p>" +
      '<p class="muted" style="font-size:.82rem;margin:0">该键不产生校验摘要主行与挂靠边；越界徽与可核徽不会并写。请更换归档键（新 arc_no）重走链，同键清界后也不再开放再点核验。</p>';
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
        const out = await MF.post("/api/codec/checksum", { hex });
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
      } catch (ex) { MF.flash(ex, true); }
    };

    const vf = document.getElementById("verify-form");
    if (vf) vf.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(vf);
      const body = {
        chk_no: String(fd.get("chk_no") || "").trim(),
        arc_no: String(fd.get("arc_no") || "").trim(),
        expect_hex: String(fd.get("expect_hex") || "").trim(),
        hex: String(fd.get("hex") || "").trim()
      };
      if (!body.chk_no || !body.arc_no) { MF.flash("chk_no 与 arc_no 必填", true); return; }
      if (!body.hex) { MF.flash("请粘贴待核验包 hex（本口服务端实算 sha256）", true); return; }
      const btn = vf.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        const res = await MF.post("/api/checksums/verify", body);
        renderVerifyOk(res, body);
        const replay = !!(res.item && res.item.idempotent_replay);
        MF.flash("核验落库成功：" + body.chk_no + (replay ? "（同单号幂等回放，仅一行）" : ""), false);
        vf.reset();
        await refresh();
      } catch (ex) {
        renderVerifyReject(ex);
        MF.flash(ex, true);
        await MF.loadLedger();
      } finally {
        if (btn) btn.disabled = false;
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
