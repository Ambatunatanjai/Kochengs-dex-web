/* Dashboard ringkasan: resource aktual runner + storage, polling status. */
(function () {
  "use strict";
  if (!window.KDS) return;
  const { api, toast, formatDateTime, statusTone, setText, parseDate } = window.KDS;
  const root = document.querySelector("[data-dashboard]");
  if (!root) return;

  const state = { status: null, timer: null, ticking: null, serverOffsetMs: 0, failures: 0, warned: false };

  function fmtBytes(bytes) {
    const v = Number(bytes) || 0;
    if (v <= 0) return "0 MB";
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(2)} MB`;
    return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function fmtCountdown(totalSeconds) {
    const s = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${pad(m)}:${pad(sec)}`;
  }

  function bar(selector, percent) {
    const node = document.querySelector(selector);
    if (node) node.style.width = `${Math.min(100, Math.max(0, Number(percent) || 0))}%`;
  }

  function render(data) {
    state.status = data;
    const serverNow = parseDate(data.server_time);
    if (serverNow) state.serverOffsetMs = serverNow.getTime() - Date.now();
    const t = serverNow ? serverNow.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "Asia/Jakarta" }) + " WIB" : "";
    setText("[data-last-updated]", t ? `Diperbarui ${t}` : "");

    const session = data.session;
    const tone = statusTone(session);
    const pill = document.querySelector("[data-status-pill]");
    if (pill) pill.dataset.tone = tone;
    setText("[data-status-label]", session ? session.status_label : "Belum ada sesi");
    setText("[data-session-status]", session ? session.status_label : "Belum ada sesi");
    setText("[data-conn-ip]", session?.ip || "—");
    setText("[data-conn-ip-label]", session?.connection_mode === "gateway" ? "IP VPS (Gateway)" : "IP Tailscale");
    const modeBadge = document.querySelector("[data-conn-mode]");
    const effectiveMode = session?.connection_mode || data.config?.preferred_connection_mode;
    if (modeBadge) modeBadge.dataset.tone = effectiveMode === "gateway" ? "idle" : "ok";
    setText("[data-conn-mode]", session?.connection_mode_label || (effectiveMode === "gateway" ? "Public VPS Gateway" : effectiveMode ? "Tailscale" : "—"));
    setText(
      "[data-gw-endpoint]",
      session?.connection_mode === "gateway" && session?.gateway_public_host && session?.gateway_port
        ? `${session.gateway_public_host}:${session.gateway_port}`
        : session?.port || "—"
    );
    setText("[data-conn-hostname]", session?.hostname || "—");
    setText("[data-conn-username]", session?.rdp_username || "—");
    setText("[data-session-duration]", session?.duration_label || "—");
    setText("[data-session-started]", session ? formatDateTime(session.started_at) : "—");
    setText("[data-session-expires]", session ? formatDateTime(session.expires_at) : "—");

    const missing = Array.isArray(data.config?.missing) ? data.config.missing : [];
    const callout = document.querySelector("[data-setup-callout]");
    if (callout) callout.hidden = missing.length === 0;

    const res = data.resources || {};
    const statusText = (status) =>
      ({
        ok: "Status: Terbaca dari runner",
        stale: "Status: Gagal memperbarui — menampilkan data terakhir yang mungkin kedaluwarsa",
        no_session: "Status: RDP belum berjalan / Offline",
        unavailable: "Status: Gagal membaca data dari runner",
      })[status] || "Status: —";
    const cpuPct = res.cpu?.load_percent;
    setText("[data-res-cpu-percent]", cpuPct == null ? "—" : `${Number(cpuPct).toFixed(1)} %`);
    bar("[data-res-cpu-bar]", cpuPct);
    setText(
      "[data-res-cpu-detail]",
      cpuPct == null
        ? `${res.cpu?.count ?? "—"} core tersedia · sampel beban belum tersedia — CPU runner hanya dapat dibaca saat sesi berjalan`
        : `${res.cpu?.count ?? "—"} core · beban CPU dari sampel runner`
    );
    setText("[data-res-cpu-status]", statusText(res.cpu?.status));

    const ram = res.ram || {};
    setText("[data-res-ram-percent]", ram.used_percent == null ? "—" : `${Number(ram.used_percent).toFixed(1)} %`);
    bar("[data-res-ram-bar]", ram.used_percent);
    setText(
      "[data-res-ram-detail]",
      ram.used_bytes == null
        ? `Kapasitas ${fmtBytes(ram.total_bytes)} (standar runner windows-latest) · pemakaian terbaca saat sesi aktif`
        : `${fmtBytes(ram.used_bytes)} terpakai dari ${fmtBytes(ram.total_bytes)}`
    );
    setText("[data-res-ram-status]", statusText(ram.status));

    const disk = res.disk || {};
    setText("[data-res-disk-percent]", disk.used_percent == null ? "—" : `${Number(disk.used_percent).toFixed(1)} %`);
    bar("[data-res-disk-bar]", disk.used_percent);
    setText(
      "[data-res-disk-detail]",
      disk.used_bytes == null
        ? `Kapasitas ${fmtBytes(disk.total_bytes)} (standar runner windows-latest) · pemakaian terbaca saat sesi aktif`
        : `${fmtBytes(disk.used_bytes)} terpakai dari ${fmtBytes(disk.total_bytes)} · sisa ${fmtBytes(disk.free_bytes)}`
    );
    setText("[data-res-disk-status]", statusText(disk.status));

    const sourceNode = document.querySelector("[data-res-source]");
    if (sourceNode) {
      sourceNode.textContent =
        res.source === "runner" && res.sampled_at
          ? `Sampel resource aktual dari mesin runner GitHub-hosted tempat RDP berjalan (bukan proses RDP di dalamnya) · terakhir diperbarui ${formatDateTime(res.sampled_at)} · diperbarui berkala oleh runner selama sesi berjalan.`
          : "Belum ada sampel resource — panel tidak mengarang angka. Kapasitas memakai standar runner GitHub-hosted windows-latest; pemakaian aktual terbaca setelah sesi RDP aktif.";
    }

    const persistent = res.persistent || data.persistent || {};
    setText("[data-storage-used]", persistent.size_bytes == null ? "—" : fmtBytes(persistent.size_bytes));
    setText("[data-storage-capacity]", `${persistent.max_mb ?? "—"} MB`);
    setText("[data-storage-percent]", persistent.used_percent == null ? "—" : `${Number(persistent.used_percent).toFixed(1)} %`);
    bar("[data-storage-bar]", persistent.used_percent);
    setText("[data-storage-checked]", persistent.size_checked_at ? formatDateTime(persistent.size_checked_at) : "—");

    const repo = res.repository || {};
    setText("[data-repo-size]", repo.size_kb == null ? "—" : fmtBytes(Number(repo.size_kb) * 1024));
    setText("[data-repo-checked]", repo.size_checked_at ? formatDateTime(repo.size_checked_at) : "—");

    tickCountdown();
  }

  function tickCountdown() {
    const session = state.status?.session;
    const node = document.querySelector("[data-session-countdown]");
    if (!node) return;
    if (!session?.expires_at) {
      node.textContent = "—";
      return;
    }
    const expiresMs = new Date(session.expires_at).getTime();
    if (Number.isNaN(expiresMs)) return;
    const remaining = Math.max(0, (expiresMs - (Date.now() + state.serverOffsetMs)) / 1000);
    node.textContent = session.active ? `${fmtCountdown(remaining)} tersisa` : "Berakhir";
  }

  async function load(first) {
    try {
      const data = await api("/api/status");
      state.failures = 0;
      state.warned = false;
      render(data);
    } catch (error) {
      state.failures += 1;
      if (first) toast(error.message, "error");
      else if (state.failures >= 2 && !state.warned) {
        state.warned = true;
        toast(`Pembaruan dashboard gagal: ${error.message}`, "error", 8000);
      }
    } finally {
      schedule();
    }
  }

  function schedule() {
    if (state.timer) window.clearTimeout(state.timer);
    state.timer = window.setTimeout(() => {
      if (!document.hidden) load(false);
      else schedule();
    }, 5000);
  }

  document.querySelector("[data-refresh-status]")?.addEventListener("click", () => load(false));
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) load(false);
  });
  window.addEventListener("pageshow", () => load(false));
  state.ticking = window.setInterval(tickCountdown, 1000);
  load(true);
})();
