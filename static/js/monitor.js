/* Live monitor page */
(function () {
  "use strict";

  if (!window.KDS) return;
  const { api, toast, setLogPaused, formatDateTime, formatDuration, statusTone } = window.KDS;
  const root = document.querySelector("[data-monitor]");
  if (!root) return;

  const els = {
    pill: document.querySelector("[data-status-pill]"),
    label: document.querySelector("[data-status-label]"),
    phases: document.querySelector("[data-phase-list]"),
    note: document.querySelector("[data-progress-note]"),
    ip: document.querySelector("[data-monitor-ip]"),
    hostname: document.querySelector("[data-monitor-hostname]"),
    run: document.querySelector("[data-monitor-run]"),
    expires: document.querySelector("[data-monitor-expires]"),
    status: document.querySelector("[data-monitor-status]"),
    workflow: document.querySelector("[data-monitor-workflow]"),
    output: document.querySelector("[data-log-output]"),
    meta: document.querySelector("[data-log-meta]"),
    count: document.querySelector("[data-log-count]"),
    live: document.querySelector("[data-live-flag]"),
    pause: document.querySelector("[data-log-pause]"),
  };

  let paused = false;
  let lastSession = null;
  let pendingLogs = null;
  let logsSignature = "";
  let ticking = false;

  function setText(node, value) {
    if (node) node.textContent = value == null || value === "" ? "—" : value;
  }

  function renderPhases(phases) {
    if (!els.phases) return;
    const byKey = new Map((phases || []).map((phase) => [phase.key, phase]));
    els.phases.querySelectorAll("[data-phase-key]").forEach((node) => {
      const phase = byKey.get(node.dataset.phaseKey);
      if (!phase) return;
      node.dataset.state = phase.state;
      const label = node.querySelector(".phase-state");
      if (label) {
        label.textContent =
          phase.state === "done" ? "Selesai" : phase.state === "active" ? "Berjalan" : phase.state === "error" ? "Gagal" : "Menunggu";
      }
    });
  }

  function renderStatus(data) {
    const session = data.session;
    lastSession = session;
    const tone = statusTone(session);
    if (els.pill) {
      els.pill.dataset.tone = tone;
      setText(els.label, session ? session.status_label : "Belum ada sesi");
    }
    renderPhases(data.phases || []);
    setText(els.note, session?.error || session?.progress_note || "Menunggu sesi dimulai…");
    setText(els.status, session?.status_label || "—");
    setText(els.ip, session?.ip || "—");
    setText(els.hostname, session?.hostname || "—");
    setText(els.run, session?.run_id ? `#${session.run_id}` : "—");
    setText(els.expires, session ? formatDateTime(session.expires_at) : "—");
    if (els.workflow) {
      els.workflow.hidden = !(session && session.workflow_url);
      if (session?.workflow_url) els.workflow.href = session.workflow_url;
    }
    if (els.live) els.live.dataset.tone = session?.active && !paused ? "active" : "idle";
  }

  function classify(line) {
    if (/\[redacted\]|error|failed|exception|throw|fatal/i.test(line)) return "is-error";
    if (/warning|warn:/i.test(line)) return "is-warn";
    if (/CONNECTION READY|Desktop is live|Tailnet address|Remote Desktop is listening/i.test(line)) return "is-marker";
    if (/==>|\[Kochengsdex\]/i.test(line)) return "is-ok";
    return "";
  }

  function logSignature(data) {
    const lines = data.lines || [];
    return [data.available ? "1" : "0", data.run_id || "", data.line_count ?? lines.length, lines.length, lines[0] || "", lines[lines.length - 1] || "", data.message || ""].join("|");
  }

  function renderLogs(data) {
    if (!els.output) return;
    // Pause = bekukan tampilan. Payload terbaru disimpan sebagai
    // pending dan digambar utuh saat pengguna melanjutkan, sehingga
    // tidak ada baris yang hilang/terduplikasi oleh render parsial.
    if (paused) {
      pendingLogs = data;
      return;
    }
    const signature = logSignature(data);
    if (signature === logsSignature && els.output.children.length) return;
    logsSignature = signature;
    pendingLogs = null;
    els.output.innerHTML = "";
    if (!data.available) {
      const placeholder = document.createElement("span");
      placeholder.className = "log-placeholder";
      placeholder.textContent = data.message || "Log belum tersedia.";
      els.output.appendChild(placeholder);
    } else {
      const fragment = document.createDocumentFragment();
      for (const line of data.lines || []) {
        const span = document.createElement("span");
        span.className = `log-line ${classify(line)}`.trim();
        span.textContent = line || " ";
        fragment.appendChild(span);
        fragment.appendChild(document.createTextNode("\n"));
      }
      els.output.appendChild(fragment);
      if (!paused) els.output.scrollTop = els.output.scrollHeight;
    }
    setText(
      els.meta,
      data.available ? `Run #${data.run_id || "—"} · fase: ${data.phase || "—"}` : data.message || "Menunggu workflow"
    );
    setText(els.count, data.available ? `${data.line_count ?? (data.lines || []).length} baris${data.truncated ? " (dipotong)" : ""}` : "");
  }

  async function tick() {
    // Guard overlap: respons GitHub bisa lebih lambat dari interval
    // polling; tanpa guard ini request menumpuk dan urutan render bisa
    // tertukar (payload lama menggambar setelah payload baru).
    if (ticking) return;
    ticking = true;
    try {
      const data = await api("/api/status");
      renderStatus(data);
    } catch (error) {
      /* diam, coba lagi pada tick berikutnya */
    }
    try {
      const logs = await api("/api/logs");
      renderLogs(logs);
    } catch (error) {
      /* diam: tampilan log terakhir dipertahankan, tidak dikosongkan */
    } finally {
      ticking = false;
    }
  }

  document.querySelector("[data-refresh-status]")?.addEventListener("click", () => {
    toast("Memuat ulang status…", "info", 1400);
    tick();
  });

  els.pause?.addEventListener("click", () => {
    // Pause hanya membekukan tampilan log di browser ini. Workflow di
    // GitHub tidak pernah diberi perintah berhenti dari tombol ini.
    paused = !paused;
    setLogPaused(els.pause, paused);
    toast(
      paused ? "Tampilan log dijeda. Workflow tetap berjalan." : "Tampilan log dilanjutkan.",
      "info",
      1800
    );
    if (!paused) {
      if (pendingLogs) {
        const latest = pendingLogs;
        pendingLogs = null;
        logsSignature = "";
        renderLogs(latest);
      } else {
        tick();
      }
      if (els.output) els.output.scrollTop = els.output.scrollHeight;
    }
    if (els.live) els.live.dataset.tone = lastSession?.active && !paused ? "active" : "idle";
  });

  tick();
  window.setInterval(() => {
    if (!document.hidden) tick();
  }, 5000);

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) tick();
  });

  window.addEventListener("pageshow", () => tick());

  window.setInterval(() => {
    if (lastSession?.active && lastSession.expires_at) {
      const remaining = Math.max(0, (new Date(lastSession.expires_at).getTime() - Date.now()) / 1000);
      setText(els.note, `${formatDuration(remaining)} tersisa · ${lastSession.progress_note || "Sesi berjalan"}`);
    }
  }, 30000);
})();
