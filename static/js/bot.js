/* Bot Manager: status, kontrol, file manager, konsol realtime (polling). */
(function () {
  "use strict";
  if (!window.KDS) return;
  const { api, toast, confirmAction, copyText, setText, show } = window.KDS;
  if (!document.querySelector("[data-bot-root]")) return;

  const state = {
    path: "",
    sinceId: 0,
    paused: false,
    sending: false,
    sessionId: null,
    tracked: new Map(),
    statusTimer: null,
    logTimer: null,
  };
  const el = {
    console: document.querySelector("[data-bot-console]"),
    autoscroll: document.querySelector("[data-console-autoscroll]"),
    pauseBtn: document.querySelector("[data-console-pause]"),
    body: document.querySelector("[data-fm-body]"),
    crumbs: document.querySelector("[data-fm-crumbs]"),
    uploadInput: document.querySelector("[data-fm-upload-input]"),
    progressWrap: document.querySelector("[data-fm-progress-wrap]"),
    progressBar: document.querySelector("[data-fm-progress-bar]"),
    progressLabel: document.querySelector("[data-fm-progress-label]"),
  };

  function fmtMB(bytes) {
    if (bytes == null) return "—";
    return `${(Number(bytes) / (1024 * 1024)).toFixed(2)} MB`;
  }
  function fmtUptime(seconds) {
    if (seconds == null) return "Bot tidak sedang berjalan.";
    const h = Math.floor(seconds / 3600), m = Math.floor((seconds % 3600) / 60), s = seconds % 60;
    return h > 0 ? `Berjalan ${h} j ${m} m ${s} d` : m > 0 ? `Berjalan ${m} m ${s} d` : `Berjalan ${s} d`;
  }
  function toneFor(status) {
    return { running: "ok", starting: "active", restarting: "active", stopping: "warn", crashed: "error", error: "error", offline: "idle" }[status] || "idle";
  }
  function fmtTime(iso) {
    const d = new Date(iso || "");
    if (Number.isNaN(d.getTime())) return "";
    return new Intl.DateTimeFormat("id-ID", { hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "Asia/Jakarta" }).format(d) + " WIB";
  }

  function renderStatus(data) {
    const bot = data.bot || {};
    // Ganti sesi RDP: kosongkan console + reset cursor log agar log sesi
    // lama tidak tercampur dan tampak seperti Runner restart berulang.
    const currentSessionId = data.session?.id ?? null;
    if (state.sessionId !== null && currentSessionId !== state.sessionId) {
      if (el.console) el.console.innerHTML = "";
      const depsCard = document.querySelector("[data-deps-progress-card]");
      if (depsCard) depsCard.hidden = true;
      state.sinceId = 0;
      setText("[data-console-meta]", "Sesi RDP berganti. Menunggu log Kocheng Runner pada sesi ini…");
    }
    state.sessionId = currentSessionId;
    if (state.sinceId === 0 && currentSessionId !== null && el.console && !el.console.children.length) {
      loadLogs();
    }
    setText("[data-bot-status-label]", String(bot.status || "offline").toUpperCase());
    setText("[data-bot-state]", String(bot.status || "offline").toUpperCase());
    const badge = document.querySelector("[data-bot-state-badge]");
    if (badge) { badge.dataset.tone = toneFor(bot.status); badge.textContent = bot.status || "offline"; }
    const pill = document.querySelector("[data-bot-pill]");
    if (pill) pill.dataset.tone = toneFor(bot.status);
    setText("[data-bot-uptime]", fmtUptime(bot.uptime_seconds));
    setText("[data-bot-error]", bot.error || "");
    setText("[data-agent-state]", data.agent?.state_label || (data.agent?.online ? "Kocheng Runner online" : "Kocheng Runner terputus"));
    const ab = document.querySelector("[data-agent-badge]");
    if (ab) { ab.dataset.tone = data.agent?.online && data.agent?.session_active !== false ? "ok" : "idle"; ab.textContent = data.agent?.hostname || "—"; }
    if (data.agent?.online && data.agent?.session_active) {
      setText("[data-agent-detail]", "Agent terhubung dari sesi RDP aktif.");
    } else if (data.agent?.online && data.agent?.session_active === false) {
      setText("[data-agent-detail]", `Runner terakhir terhubung pada sesi RDP sebelumnya (sesi #${data.agent.session_id ?? "—"}), bukan sesi aktif saat ini. Heartbeat terakhir: ${data.agent?.last_seen_at ? fmtTime(data.agent.last_seen_at) : "—"}.`);
    } else {
      setText("[data-agent-detail]", `Heartbeat terakhir: ${data.agent?.last_seen_at ? fmtTime(data.agent.last_seen_at) : "belum pernah"}.`);
    }
    setText("[data-bot-project]", `${data.project?.file_count ?? 0} file`);
    setText("[data-bot-runtime]", data.runtime || "auto");
    setText("[data-bot-entry]", data.entry_point || "otomatis");
    setText("[data-bot-cpu]", bot.cpu_percent != null ? `${Number(bot.cpu_percent).toFixed(1)} %` : "—");
    setText("[data-bot-mem]", bot.mem_mb != null ? `${Number(bot.mem_mb).toFixed(1)} MB` : "—");
    setText("[data-bot-mem-percent]", bot.mem_percent != null ? `(${Number(bot.mem_percent).toFixed(1)}% dari RAM RDP)` : "");
    setText("[data-bot-node]", bot.node_version ? `v${bot.node_version}.x (pilihan)` : "otomatis dari project/runner");
    const consoleInput = document.querySelector("[data-console-input]");
    const consoleInputBtn = document.querySelector("[data-console-input-btn]");
    const botAlive = bot.status === "running" || bot.status === "starting";
    if (consoleInput) {
      consoleInput.disabled = !botAlive;
      consoleInput.placeholder = botAlive
        ? "Kirim teks ke stdin bot (mis. nomor WhatsApp), lalu Enter…"
        : "Bot tidak sedang berjalan — input console nonaktif.";
    }
    if (consoleInputBtn) consoleInputBtn.disabled = !botAlive;
    show(document.querySelector("[data-bot-rdp-warning]"), !data.session?.active);
    const warnEl = document.querySelector("[data-bot-rdp-warning]");
    if (warnEl && !data.session?.active && (data.session?.reason || data.rdp?.reason)) {
      warnEl.textContent = data.session?.reason || data.rdp?.reason;
    }
    const sb = document.querySelector("[data-bot-session-badge]");
    if (sb) sb.textContent = data.session?.active ? `RDP aktif · ${data.session.connection_mode || ""}` : (data.session?.state_label || data.rdp?.state_label || "RDP nonaktif");

    // Notifikasi hasil perintah hanya setelah backend/agent melaporkan selesai.
    const successText = { start: "Bot berhasil dijalankan.", restart: "Bot berhasil di-restart.", stop: "Bot berhasil dihentikan.", deploy: "Project berhasil disiapkan di RDP." };
    for (const cmd of data.commands || []) {
      if (!state.tracked.has(cmd.id)) continue;
      if (cmd.status === "completed") {
        toast(successText[cmd.type] || `Perintah ${cmd.type} selesai.`, "success");
        setText("[data-bot-command-status]", successText[cmd.type] || `Perintah ${cmd.type} selesai.`);
        state.tracked.delete(cmd.id);
      } else if (cmd.status === "failed") {
        const msg = `${cmd.type === "start" ? "Start" : cmd.type === "restart" ? "Restart" : cmd.type === "stop" ? "Stop" : "Deploy"} gagal: ${cmd.error || "proses gagal di Runner (lihat Console)"}`;
        toast(msg, "error");
        setText("[data-bot-command-status]", msg);
        state.tracked.delete(cmd.id);
      }
    }

    // Kondisi tombol mengikuti `controls` backend (dihitung dari sesi,
    // Runner, dan status bot yang sebenarnya) — bukan tebakan frontend.
    // Fallback lokal hanya bila payload lama tanpa controls.
    const controls = data.controls || null;
    const preparing = controls
      ? Boolean(controls.preparing)
      : (data.commands || []).some(
          (c) => ["pending", "delivered"].includes(c.status) && (data.session?.id == null || c.session_id === data.session.id),
        );
    if (preparing) setText("[data-bot-state]", "PREPARING");
    const reasons = [];
    document.querySelectorAll("[data-bot-command]").forEach((btn) => {
      const t = btn.dataset.botCommand;
      let disabled;
      let reason = "";
      if (controls && controls[t]) {
        disabled = !controls[t].enabled;
        reason = controls[t].reason || "";
      } else if (preparing) {
        disabled = true;
        reason = "Perintah bot sedang diproses Kocheng Runner. Tunggu selesai atau lihat Console.";
      } else if (t === "start") {
        disabled = ["running", "starting", "restarting", "stopping"].includes(bot.status);
      } else if (t === "stop") {
        disabled = !["running", "starting"].includes(bot.status);
      } else {
        disabled = !["running", "crashed", "error"].includes(bot.status);
      }
      btn.disabled = disabled || state.sending;
      if (disabled && reason && !reasons.includes(reason)) reasons.push(reason);
    });
    setText("[data-bot-command-reason]", reasons.join(" "));
    // Status instalasi persisten dari backend: kartu progres pulih setelah
    // refresh/login kembali tanpa bergantung pada baris log yang kebetulan
    // masih ada di jendela polling.
    if (data.deps) {
      renderDepsProgress(data.deps);
    }
  }

  async function loadStatus() {
    try {
      renderStatus(await api("/api/bot/status"));
    } catch (e) { /* dijaga oleh polling berikutnya */ }
  }

  function fmtDuration(seconds) {
    if (seconds == null || Number.isNaN(Number(seconds))) return null;
    const total = Math.max(0, Math.round(Number(seconds)));
    const h = Math.floor(total / 3600), m = Math.floor((total % 3600) / 60), s = total % 60;
    const mm = h > 0 ? String(m).padStart(2, "0") : String(m).padStart(2, "0");
    return `${String(h).padStart(2, "0")}:${mm}:${String(s).padStart(2, "0")}`;
  }

  // Progres instalasi dependency dari payload runner [DEPS-PROGRESS] {...}:
  // persen hanya bila runner mengetahui total paket (lockfile/manifest),
  // ETA hanya bila runner mengirim angka dari laju aktual. Baris ini
  // tidak pernah ditampilkan sebagai log console biasa.
  function renderDepsProgress(p) {
    const card = document.querySelector("[data-deps-progress-card]");
    if (!card || !p) return;
    const status = p.status || "installing";
    card.hidden = false;
    setText("[data-deps-title]", status === "success" ? "DEPENDENCY INSTALLATION COMPLETE" : status === "failed" ? "DEPENDENCY INSTALLATION FAILED" : status === "interrupted" ? "DEPENDENCY INSTALLATION INTERRUPTED" : status === "validating" ? "VALIDATING DEPENDENCIES" : status === "preparing" ? "PREPARING INSTALLATION" : "INSTALLING DEPENDENCIES");
    setText("[data-deps-runtime]", p.runtime === "python" ? "Python" : p.runtime === "node" ? "Node.js" : "Dependency");
    const badge = document.querySelector("[data-deps-status]");
    if (badge) {
      badge.dataset.tone = status === "success" ? "ok" : status === "failed" || status === "interrupted" ? "error" : "active";
      badge.textContent = status === "success" ? "Berhasil" : status === "failed" ? "Gagal" : status === "interrupted" ? "Terhenti" : status === "validating" ? "Validating…" : status === "preparing" ? "Preparing…" : "Installing…";
    }
    const wrap = document.querySelector("[data-deps-bar-wrap]");
    const bar = document.querySelector("[data-deps-bar]");
    let pct = typeof p.percent === "number" ? p.percent : null;
    if (pct !== null && ["installing", "preparing", "validating"].includes(status)) pct = Math.min(99, pct);
    if (pct === null) {
      if (wrap) wrap.style.display = "none";
      setText("[data-deps-percent-label]", "total paket belum diketahui dari lockfile/manifest");
    } else {
      if (wrap) wrap.style.display = "";
      if (bar) bar.style.width = `${pct}%`;
      if (wrap) wrap.setAttribute("aria-valuenow", String(pct));
      const filled = Math.round((pct / 100) * 20);
      setText("[data-deps-percent-label]", `[${"█".repeat(filled)}${"░".repeat(Math.max(0, 20 - filled))}] ${pct}%`);
    }
    setText("[data-deps-packages]", p.total_packages != null ? `Package: ${p.done_packages ?? 0} / ${p.total_packages}` : `Package terpasang: ${p.done_packages ?? 0} (total belum tersedia)`);
    // current_package adalah paket yang paling baru terdeteksi muncul di
    // disk, BUKAN klaim paket yang sedang diunduh npm saat ini. Bila
    // hitungan sudah mencapai total tetapi proses belum keluar, npm
    // masih menautkan paket/bin — tampilkan tahap itu secara jujur.
    const active = ["installing", "preparing", "validating"].includes(status);
    const finalizing = status === "installing" && p.total_packages != null && (p.done_packages ?? 0) >= p.total_packages;
    // Nama paket eksplisit dari runner (mis. fase rebuild script) selalu
    // didahulukan; teks "menautkan paket" hanya bila runner tidak sedang
    // melaporkan paket tertentu. Status terminal tidak menampilkan nama
    // paket basi sama sekali.
    setText("[data-deps-current]", active && p.current_package ? `Sedang diproses: ${p.current_package}` : finalizing ? "Menyelesaikan instalasi (menautkan paket)…" : status === "installing" ? "Sedang memasang: memeriksa paket…" : "");
    const elapsed = fmtDuration(p.elapsed_s);
    setText("[data-deps-elapsed]", elapsed ? `Waktu berjalan: ${elapsed}` : "");
    const eta = fmtDuration(p.eta_s);
    setText("[data-deps-eta]", status === "installing" ? (eta ? `Estimasi selesai: ± ${eta}` : "Estimasi selesai: Estimasi belum tersedia") : "");
    setText("[data-deps-error]", p.error ? (status === "success" ? `Peringatan: ${p.error}` : `Penyebab: ${p.error}`) : status === "interrupted" ? "Penyebab: instalasi terhenti sebelum selesai (sesi/proses berakhir)." : "");
    const retryWrap = document.querySelector("[data-deps-retry-wrap]");
    if (retryWrap) retryWrap.hidden = !(status === "failed" || status === "interrupted");
    if (state.depsHideTimer) { clearTimeout(state.depsHideTimer); state.depsHideTimer = null; }
    if (status === "success" && !p.error) {
      state.depsHideTimer = window.setTimeout(() => { card.hidden = true; }, 3000);
    }
  }

  // Rendering batch per frame: log padat tidak memaksa layout ulang per
  // baris. Baris tetap inkremental (cursor since_id di server), DOM
  // dibatasi 500 node terakhir.
  const pendingLines = [];
  let renderScheduled = false;
  function flushPendingLines() {
    renderScheduled = false;
    if (!el.console) { pendingLines.length = 0; return; }
    const frag = document.createDocumentFragment();
    let count = 0;
    while (pendingLines.length && count < 150) {
      const item = pendingLines.shift();
      const rawLine = item.line || "";
      if (rawLine.startsWith("[DEPS-PROGRESS] ")) {
        try { renderDepsProgress(JSON.parse(rawLine.slice("[DEPS-PROGRESS] ".length))); } catch { /* payload rusak diabaikan */ }
        continue;
      }
      const row = document.createElement("div");
      let cls = `bot-console-line is-${item.stream || "stdout"}`;
      if ((item.stream || "") === "system" && /berhasil|sukses|terhubung|tersedia/i.test(rawLine)) cls += " is-success";
      row.className = cls;
      const time = document.createElement("span");
      time.className = "bot-console-time";
      time.textContent = `[${fmtTime(item.ts || item.created_at)}]`;
      const text = document.createElement("span");
      text.textContent = rawLine;
      row.append(time, text);
      frag.appendChild(row);
      count++;
    }
    el.console.appendChild(frag);
    while (el.console.children.length > 500) el.console.firstChild.remove();
    if (el.autoscroll?.checked) el.console.scrollTop = el.console.scrollHeight;
    if (pendingLines.length && !renderScheduled) {
      renderScheduled = true;
      requestAnimationFrame(flushPendingLines);
    }
  }
  function appendLine(item) {
    pendingLines.push(item);
    if (pendingLines.length > 2000) pendingLines.splice(0, pendingLines.length - 2000);
    if (!renderScheduled) {
      renderScheduled = true;
      requestAnimationFrame(flushPendingLines);
    }
  }

  async function loadLogs() {
    try {
      const sessionParam = state.sessionId ? `&session_id=${state.sessionId}` : "";
      const data = await api(`/api/bot/logs?since_id=${state.sinceId}&limit=300${sessionParam}`);
      state.sinceId = data.latest_id || state.sinceId;
      const lines = data.lines || [];
      // Pause hanya menghentikan auto-scroll (appendLine memeriksa checkbox),
      // proses bot dan penerimaan log tetap berjalan.
      lines.forEach(appendLine);
      if (lines.length) setText("[data-console-meta]", `${lines.length} baris baru · waktu WIB.`);
    } catch (e) { /* polling berikutnya mencoba lagi */ }
  }

  function renderCrumbs() {
    if (!el.crumbs) return;
    el.crumbs.innerHTML = "";
    const mk = (label, path) => {
      const b = document.createElement("button");
      b.type = "button"; b.className = "btn btn-link fm-crumb"; b.textContent = label;
      b.addEventListener("click", () => loadFiles(path));
      return b;
    };
    const parts = state.path ? state.path.split("/") : [];
    el.crumbs.appendChild(mk("bot-project", ""));
    let acc = "";
    for (const part of parts) {
      acc = acc ? `${acc}/${part}` : part;
      const sep = document.createElement("span"); sep.textContent = "/"; sep.className = "fm-crumb-sep";
      el.crumbs.append(sep, mk(part, acc));
    }
    setText("[data-fm-path-label]", state.path ? `/${state.path}` : "/");
  }

  function fmButton(label, className, fn) {
    const b = document.createElement("button");
    b.type = "button"; b.className = className; b.textContent = label;
    b.addEventListener("click", fn);
    return b;
  }

  async function loadFiles(path) {
    state.path = path || "";
    renderCrumbs();
    if (!el.body) return;
    el.body.innerHTML = '<tr><td colspan="3">Memuat…</td></tr>';
    try {
      const data = await api(`/api/bot/files?path=${encodeURIComponent(state.path)}`);
      el.body.innerHTML = "";
      if (!data.items?.length) {
        el.body.innerHTML = '<tr><td colspan="3">Folder kosong. Unggah file atau ZIP untuk memulai project.</td></tr>';
        return;
      }
      for (const item of data.items) {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td");
        if (item.type === "dir") {
          const b = fmButton(`📁 ${item.name}`, "btn btn-link fm-dir-link", () => loadFiles(item.path));
          nameTd.appendChild(b);
        } else {
          const span = document.createElement("span");
          span.textContent = item.is_zip ? `🗜️ ${item.name}` : `📄 ${item.name}`;
          nameTd.appendChild(span);
        }
        const sizeTd = document.createElement("td");
        sizeTd.textContent = item.type === "dir" ? "—" : fmtMB(item.size_bytes);
        const act = document.createElement("td");
        const wrap = document.createElement("div");
        wrap.className = "backup-row-actions";
        const dl = document.createElement("a");
        dl.className = "btn btn-ghost"; dl.textContent = "Download"; dl.href = `/api/bot/files/download?path=${encodeURIComponent(item.path)}`;
        wrap.appendChild(dl);
        if (item.is_zip) {
          wrap.appendChild(fmButton("Extract", "btn btn-ghost", () => extractZip(item.path)));
        }
        wrap.appendChild(fmButton("Rename", "btn btn-ghost", () => renameItem(item)));
        wrap.appendChild(fmButton("Hapus", "btn btn-danger", () => deleteItem(item)));
        act.appendChild(wrap);
        tr.append(nameTd, sizeTd, act);
        el.body.appendChild(tr);
      }
    } catch (e) {
      el.body.innerHTML = "";
      const tr = document.createElement("tr");
      tr.innerHTML = "<td colspan=\"3\"></td>";
      tr.firstChild.textContent = e.message || "Gagal memuat file.";
      el.body.appendChild(tr);
    }
  }

  async function extractZip(path) {
    try {
      const data = await api("/api/bot/files/extract", { method: "POST", body: { path } });
      toast(data.message || "Ekstraksi selesai.", "success");
      loadFiles(state.path);
    } catch (e) { toast(e.message || "Ekstraksi gagal.", "error"); }
  }

  async function deleteItem(item) {
    const ok = await confirmAction({
      title: "Hapus permanen?",
      message: `${item.type === "dir" ? "Folder" : "File"} "${item.name}" akan dihapus permanen dari project. Tindakan ini tidak dapat dibatalkan.`,
      accept: "Ya, hapus permanen", danger: true,
    });
    if (!ok) return;
    try {
      const data = await api("/api/bot/files/action", { method: "POST", body: { action: "delete", path: item.path } });
      toast(data.message || "Dihapus.", "success");
      loadFiles(state.path);
    } catch (e) { toast(e.message || "Penghapusan gagal.", "error"); }
  }

  async function renameItem(item) {
    const next = window.prompt(`Nama baru untuk "${item.name}" (tanpa garis miring):`, item.name);
    if (!next || next === item.name) return;
    try {
      const data = await api("/api/bot/files/action", { method: "POST", body: { action: "rename", path: item.path, new_name: next } });
      toast(data.message || "Berhasil diganti nama.", "success");
      loadFiles(state.path);
    } catch (e) { toast(e.message || "Rename gagal.", "error"); }
  }

  function uploadFiles(fileList) {
    const files = [...(fileList || [])];
    if (!files.length) return;
    const form = new FormData();
    files.forEach((f) => form.append("files", f));
    form.append("path", state.path);
    show(el.progressWrap, true);
    if (el.progressBar) el.progressBar.style.width = "0%";
    setText("[data-fm-progress-label]", `Mengunggah ${files.length} file…`);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/bot/files/upload");
    window.KDS.csrfHeader?.(xhr);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        if (el.progressBar) el.progressBar.style.width = `${pct}%`;
        setText("[data-fm-progress-label]", `Mengunggah… ${pct}%`);
      }
    };
    xhr.onload = () => {
      show(el.progressWrap, false);
      let data = {};
      try { data = JSON.parse(xhr.responseText || "{}"); } catch { data = {}; }
      if (xhr.status >= 200 && xhr.status < 300) {
        toast(data.message || "Upload selesai.", "success");
        loadFiles(state.path); loadStatus();
      } else {
        // Tampilkan penyebab sebenarnya dari server bila tersedia;
        // respons non-JSON (mis. dari reverse proxy) ditandai status HTTP-nya.
        const serverMsg = data.error || data.message || "";
        const hint = xhr.status === 413 ? " Ukuran file melebihi batas upload server." : "";
        toast(serverMsg || `Upload gagal (HTTP ${xhr.status}).${hint}`, "error");
        setText("[data-fm-progress-label]", serverMsg || `Upload gagal (HTTP ${xhr.status}).`);
        show(el.progressWrap, true);
      }
    };
    xhr.onerror = () => { show(el.progressWrap, false); toast("Upload gagal (jaringan).", "error"); };
    xhr.send(form);
  }

  async function sendCommand(type, button) {
    if (state.sending) return; // satu request perintah dalam satu waktu
    if (type === "stop" || type === "restart") {
      const ok = await confirmAction({
        title: type === "stop" ? "Stop bot?" : "Restart bot?",
        message: type === "stop" ? "Proses bot akan dihentikan. RDP tetap berjalan." : "Proses bot lama dihentikan dulu, lalu bot dijalankan ulang.",
        accept: type === "stop" ? "Ya, stop" : "Ya, restart", danger: type === "stop",
      });
      if (!ok) return;
    }
    const original = button?.innerHTML || "";
    state.sending = true;
    if (button) { button.disabled = true; button.textContent = "Mengirim…"; }
    try {
      const data = await api("/api/bot/command", { method: "POST", body: { type } });
      if (data.command_id) state.tracked.set(data.command_id, type);
      setText("[data-bot-command-status]", data.message || `Perintah ${type} dikirim.`);
      toast(data.message || "Perintah dikirim.", "success");
      loadStatus();
    } catch (e) {
      setText("[data-bot-command-status]", e.message || "Perintah gagal.");
      toast(e.message || "Perintah gagal.", "error");
    } finally {
      state.sending = false;
      if (button) { button.disabled = false; button.innerHTML = original; }
      loadStatus(); // renderStatus menentukan disabled akhir dari controls backend
    }
  }

  document.querySelectorAll("[data-bot-command]").forEach((b) => {
    b.addEventListener("click", () => sendCommand(b.dataset.botCommand, b));
  });

  // Retry instalasi: perintah Start menjalankan ulang pemeriksaan
  // dependency di Runner (instalasi hanya bila belum lengkap/hash
  // berubah), jadi retry aman dan tidak menginstal ulang yang sudah ada.
  document.querySelector("[data-deps-retry]")?.addEventListener("click", (event) => {
    sendCommand("start", event.currentTarget);
  });

  document.querySelector("[data-bot-config-form]")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.target;
    const statusEl = form.querySelector("[data-bot-config-status]");
    try {
      const data = await api("/api/bot/config", {
        method: "POST",
        body: {
          runtime: form.querySelector("[data-bot-runtime-input]").value,
          node_version: form.querySelector("[data-bot-node-input]")?.value || "auto",
          entry_point: form.querySelector("[data-bot-entry-input]").value,
          auto_start: Boolean(form.querySelector("[data-bot-autostart-input]")?.checked),
        },
      });
      if (statusEl) statusEl.textContent = data.message || "Konfigurasi disimpan.";
      toast(data.message || "Konfigurasi disimpan.", "success");
      renderStatus(data);
    } catch (e) {
      if (statusEl) statusEl.textContent = e.message || "Penyimpanan gagal.";
      toast(e.message || "Penyimpanan gagal.", "error");
    }
  });

  el.uploadInput?.addEventListener("change", () => { uploadFiles(el.uploadInput.files); el.uploadInput.value = ""; });
  document.querySelector("[data-fm-refresh]")?.addEventListener("click", () => loadFiles(state.path));
  document.querySelector("[data-fm-mkdir]")?.addEventListener("click", async () => {
    const name = window.prompt("Nama folder baru:");
    if (!name) return;
    try {
      const data = await api("/api/bot/files/action", { method: "POST", body: { action: "mkdir", path: state.path ? `${state.path}/${name}` : name } });
      toast(data.message || "Folder dibuat.", "success");
      loadFiles(state.path);
    } catch (e) { toast(e.message || "Gagal membuat folder.", "error"); }
  });

  el.pauseBtn?.addEventListener("click", () => {
    state.paused = !state.paused;
    if (el.autoscroll) el.autoscroll.checked = !state.paused;
    el.pauseBtn.textContent = state.paused ? "Lanjutkan Scroll" : "Pause Scroll";
  });
  document.querySelector("[data-console-clear]")?.addEventListener("click", () => {
    pendingLines.length = 0;
    if (el.console) el.console.innerHTML = "";
  });
  // Ukuran font console (14px default), tersimpan lokal per browser.
  const fontSelect = document.querySelector("[data-console-font]");
  function applyConsoleFont(px) {
    if (el.console) el.console.style.fontSize = `${px}px`;
    if (fontSelect) fontSelect.value = String(px);
    try { localStorage.setItem("kd-console-font", String(px)); } catch {}
  }
  try {
    const savedFont = Number(localStorage.getItem("kd-console-font") || 14);
    if ([12, 13, 14, 16, 18].includes(savedFont)) applyConsoleFont(savedFont);
  } catch {}
  fontSelect?.addEventListener("change", () => applyConsoleFont(Number(fontSelect.value || 14)));
  // Input interaktif: teks dikirim ke stdin bot lewat backend (bukan
  // sekadar tampil lokal). Enter mengirim (submit form); hasil tampil
  // saat bot/Runner meng-echo baris stream "user".
  document.querySelector("[data-console-input-form]")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = document.querySelector("[data-console-input]");
    const statusEl = document.querySelector("[data-console-input-status]");
    const text = (input?.value || "").slice(0, 1000);
    if (!text.trim()) return;
    if (input) input.disabled = true;
    try {
      const data = await api("/api/bot/console-input", { method: "POST", body: { text } });
      if (input) { input.value = ""; input.disabled = false; input.focus(); }
      setText("[data-console-input-status]", data.message || "Input dikirim ke bot.");
    } catch (e) {
      if (input) input.disabled = false;
      setText("[data-console-input-status]", e.message || "Input gagal dikirim.");
      toast(e.message || "Input gagal dikirim.", "error");
    }
  });
  document.querySelector("[data-console-copy]")?.addEventListener("click", async () => {
    try { await copyText(el.console?.innerText || "", "Log disalin."); } catch (e) { toast(e.message || "Gagal menyalin.", "error"); }
  });

  // KDS menyediakan csrfToken langsung; helper header tidak selalu ada.
  if (!window.KDS.csrfHeader) {
    window.KDS.csrfHeader = (xhr) => { try { xhr.setRequestHeader("X-CSRF-Token", window.KDS.csrfToken); } catch {} };
  }

  loadFiles("");
  // Status dulu agar sessionId terisi sebelum log dimuat terfilter per sesi.
  loadStatus().then(() => loadLogs());
  state.statusTimer = window.setInterval(loadStatus, 5000);
  state.logTimer = window.setInterval(loadLogs, 1500);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) { loadStatus(); loadLogs(); }
  });
})();
