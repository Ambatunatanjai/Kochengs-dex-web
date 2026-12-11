/* Halaman RDP: pengaturan sesi (durasi select + auto-run), koneksi, persistent. */
(function () {
  "use strict";
  if (!window.KDS) return;
  const { api, toast, confirmAction, copyText, formatDateTime, formatDuration, statusTone, setText, show, parseDate } = window.KDS;
  const root = document.querySelector("[data-dashboard]");
  if (!root) return;

  const AUTO_RUN_MINUTES = 360;
  const state = {
    status: null,
    connection: null,
    password: null,
    revealed: false,
    autoRevealedFor: null,
    serverOffsetMs: 0,
    prefsTouched: false,
    persistentDirty: false,
    busy: false,
  };

  const el = {
    pill: document.querySelector("[data-status-pill]"),
    select: document.querySelector("[data-duration-select]"),
    selectedBadge: document.querySelector("[data-duration-selected]"),
    autoToggle: document.querySelector("[data-auto-run-toggle]"),
    autoStatus: document.querySelector("[data-auto-run-status]"),
    prefsForm: document.querySelector("[data-prefs-form]"),
    prefsSave: document.querySelector("[data-prefs-save]"),
    prefsStatus: document.querySelector("[data-prefs-status]"),
    countdown: document.querySelector("[data-session-countdown]"),
    connBody: document.querySelector("[data-connection-body]"),
    connEmpty: document.querySelector("[data-connection-empty]"),
    connBadge: document.querySelector("[data-connection-badge]"),
    connPassword: document.querySelector("[data-conn-password]"),
    passwordHint: document.querySelector("[data-password-hint]"),
    guide: document.querySelector("[data-guide-dialog]"),
    persistentForm: document.querySelector("[data-persistent-form]"),
    persistentToggle: document.querySelector("[data-persistent-toggle]"),
    persistentSave: document.querySelector("[data-persistent-save]"),
    persistentRefresh: document.querySelector("[data-persistent-refresh]"),
    persistentBadge: document.querySelector("[data-persistent-badge]"),
    persistentNote: document.querySelector("[data-persistent-note]"),
    persistentApplyNote: document.querySelector("[data-persistent-apply-note]"),
    resetForm: document.querySelector("[data-persistent-reset-form]"),
    resetConfirm: document.querySelector("[data-reset-confirm]"),
    resetButton: document.querySelector("[data-persistent-reset]"),
  };

  function session() {
    return state.status?.session || null;
  }

  function fmtCountdown(totalSeconds) {
    const s = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${pad(m)}:${pad(sec)}`;
  }

  function formatBytes(bytes) {
    const v = Number(bytes) || 0;
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB`;
  }

  function durationLabel(minutes) {
    const entry = (state.status?.durations || []).find((d) => d.minutes === Number(minutes));
    if (entry) return entry.label;
    minutes = Number(minutes) || 0;
    return minutes && minutes % 60 === 0 ? `${minutes / 60} jam` : `${minutes} menit`;
  }

  function syncDurationChrome() {
    const minutes = el.select ? Number(el.select.value) : null;
    if (el.selectedBadge) {
      el.selectedBadge.textContent = minutes ? `Terpilih: ${durationLabel(minutes)}` : "Belum dipilih";
    }
    if (el.autoToggle) {
      const sixHour = minutes === AUTO_RUN_MINUTES;
      el.autoToggle.disabled = !sixHour;
      if (!sixHour) el.autoToggle.checked = false;
    }
    if (el.autoStatus) {
      if (minutes !== AUTO_RUN_MINUTES) {
        el.autoStatus.textContent = "Auto-run Disabled — hanya tersedia bila durasi 6 jam dipilih.";
      } else if (el.autoToggle?.checked) {
        el.autoStatus.textContent = "Auto-run Enabled — sesi berikutnya (6 jam) akan dijalankan kembali otomatis di backend setelah kedaluwarsa.";
      } else {
        el.autoStatus.textContent = "Auto-run Disabled — aktifkan untuk restart otomatis setelah 6 jam.";
      }
    }
  }

  function syncPrefsFromStatus(data) {
    const config = data.config || {};
    const current = data.session || null;
    const badge = document.querySelector("[data-active-duration-badge]");
    if (badge) {
      badge.textContent = current?.duration_minutes
        ? `Berjalan: ${current.duration_label}`
        : config.preferred_duration_label
          ? `Berikutnya: ${config.preferred_duration_label}`
          : "Belum berjalan";
    }
    setText("[data-session-duration]", current?.duration_label || "—");
    if (el.persistentApplyNote) {
      el.persistentApplyNote.textContent = current?.active
        ? "Perubahan penyimpanan berlaku pada sesi berikutnya (sesi berjalan tidak berubah)."
        : "";
    }
    // Metode koneksi hanya dipilih di Settings; di sini cukup tampilkan
    // mode tersimpan yang akan dipakai START berikutnya (info read-only).
    const prefMode = config.preferred_connection_mode;
    const prefBadge = document.querySelector("[data-pref-mode-badge]");
    if (prefBadge && prefMode) {
      prefBadge.textContent = prefMode === "gateway" ? "Public VPS Gateway" : "Tailscale";
      prefBadge.dataset.tone = prefMode === "gateway" ? "idle" : "ok";
    }
    if (state.prefsTouched) return;
    const wanted = config.preferred_duration_minutes;
    if (el.select && wanted && Array.from(el.select.options).some((o) => Number(o.value) === Number(wanted))) {
      el.select.value = String(wanted);
    }
    if (el.autoToggle) el.autoToggle.checked = Boolean(config.preferred_auto_run_enabled);
    syncDurationChrome();
  }

  function syncPersistent(payload) {
    if (!payload) return;
    const enabled = Boolean(payload.enabled);
    if (el.persistentBadge) {
      el.persistentBadge.dataset.tone = enabled ? "ok" : "idle";
      el.persistentBadge.textContent = enabled ? "Aktif" : "Nonaktif";
    }
    if (el.persistentToggle && !state.persistentDirty) el.persistentToggle.checked = enabled;
    show(el.persistentNote, !enabled);
    const sid = payload.storage_id || "";
    setText("[data-persistent-storage-id]", sid ? `${sid.slice(0, 12)}…` : "Belum dibuat");
    const count = payload.file_count;
    setText(
      "[data-persistent-size]",
      count == null && payload.size_bytes == null
        ? "—"
        : `${count ?? 0} file · ${formatBytes(payload.size_bytes || 0)}${payload.size_truncated ? " (parsial)" : ""}`
    );
    setText("[data-persistent-sync]", payload.last_sync_at ? formatDateTime(payload.last_sync_at) : "—");
    setText("[data-persistent-checked]", payload.size_checked_at ? formatDateTime(payload.size_checked_at) : "—");
  }

  function tickCountdown() {
    const current = session();
    if (!current?.expires_at) {
      if (el.countdown) el.countdown.textContent = "—";
      return;
    }
    const expiresMs = new Date(current.expires_at).getTime();
    if (Number.isNaN(expiresMs)) return;
    const remaining = Math.max(0, (expiresMs - (Date.now() + state.serverOffsetMs)) / 1000);
    if (el.countdown) el.countdown.textContent = current.active ? fmtCountdown(remaining) : "Berakhir";
    if (state.connection?.active) {
      setText("[data-conn-remaining]", `${fmtCountdown(remaining)} (${formatDuration(remaining)})`);
    }
  }

  function updatePasswordLabel() {
    if (!el.connPassword) return;
    const active = Boolean(session()?.active);
    if (state.revealed && state.password) {
      el.connPassword.textContent = state.password;
      el.connPassword.title = "Klik untuk menyembunyikan";
    } else {
      el.connPassword.textContent = "••••••••••";
      el.connPassword.title = "";
    }
    if (el.passwordHint) {
      el.passwordHint.textContent = active
        ? "Password hanya ditampilkan kepada pemilik sesi yang terautentikasi."
        : "Password disembunyikan karena sesi tidak aktif.";
    }
  }

  async function ensurePassword() {
    if (state.password) return state.password;
    const data = await api("/api/connection?reveal=1");
    if (!data.password) throw new Error("Password hanya tersedia saat sesi RDP aktif.");
    state.password = data.password;
    return state.password;
  }

  function renderConnection(data) {
    if (!data || !data.available) {
      show(el.connBody, false);
      show(el.connEmpty, true);
      if (el.connBadge) {
        el.connBadge.dataset.tone = "idle";
        el.connBadge.textContent = "Menunggu";
      }
      return;
    }
    show(el.connBody, true);
    show(el.connEmpty, false);
    const isGateway = data.connection_mode === "gateway";
    setText("[data-conn-ip-label]", isGateway ? "IP VPS (Gateway)" : "Tailscale IP");
    const connModeBadge = document.querySelector("[data-conn-mode]");
    if (connModeBadge) connModeBadge.dataset.tone = isGateway ? "idle" : "ok";
    setText("[data-conn-mode]", data.connection_mode_label || (isGateway ? "Public VPS Gateway" : "Tailscale"));
    document.querySelectorAll("[data-gateway-field]").forEach((node) => {
      node.hidden = !isGateway;
    });
    show(document.querySelector("[data-guide-tailscale]"), !isGateway);
    show(document.querySelector("[data-guide-gateway]"), isGateway);
    setText("[data-conn-ip]", data.ip || "—");
    setText("[data-conn-hostname]", data.hostname || "—");
    setText("[data-conn-port]", data.port || 3389);
    setText("[data-conn-endpoint]", data.endpoint || (data.ip && data.port ? `${data.ip}:${data.port}` : "—"));
    const gwLabel = { ready: "Aktif (terverifikasi)", allocated: "Menunggu tunnel", tunnel_starting: "FRPC membuat tunnel", verifying: "Memverifikasi endpoint", released: "Dilepas", failed: "Gagal", none: "—" }[data.gateway_status] || data.gateway_status || "—";
    setText("[data-gw-frpc]", gwLabel);
    setText("[data-gw-endpoint-status]", data.gateway_status === "ready" ? "Aktif — endpoint terverifikasi" : gwLabel);
    setText("[data-conn-username]", data.username || "—");
    setText("[data-conn-started]", formatDateTime(data.started_at));
    setText("[data-conn-expires]", formatDateTime(data.expires_at));
    if (el.connBadge) {
      el.connBadge.dataset.tone = data.active ? "ok" : "idle";
      el.connBadge.textContent = data.active ? "Aktif" : "Tidak aktif";
    }
    if (!data.active) {
      state.revealed = false;
      state.password = null;
      state.autoRevealedFor = null;
    }
    updatePasswordLabel();
    if (data.active && !state.password) {
      const key = `${data.ip}:${data.expires_at}`;
      if (state.autoRevealedFor !== key) {
        state.autoRevealedFor = key;
        ensurePassword()
          .then(() => {
            state.revealed = true;
            updatePasswordLabel();
          })
          .catch(() => {
            state.autoRevealedFor = null;
          });
      }
    }
  }

  async function loadConnection() {
    try {
      const data = await api("/api/connection");
      state.connection = data;
      renderConnection(data);
    } catch {
      show(el.connBody, false);
      show(el.connEmpty, true);
    }
  }

  function renderStatus(data) {
    state.status = data;
    const serverNow = parseDate(data.server_time);
    if (serverNow) state.serverOffsetMs = serverNow.getTime() - Date.now();
    setText(
      "[data-last-updated]",
      `Diperbarui ${serverNow ? serverNow.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "Asia/Jakarta" }) : ""} WIB`
    );
    const current = data.session;
    if (el.pill) {
      el.pill.dataset.tone = statusTone(current);
      const label = el.pill.querySelector("[data-status-label]");
      if (label) label.textContent = current ? current.status_label : "Belum ada sesi";
    }
    syncPrefsFromStatus(data);
    syncPersistent(data.persistent || null);
    tickCountdown();
    if (current?.connection_ready) loadConnection();
    else {
      state.connection = null;
      state.password = null;
      state.revealed = false;
      renderConnection(null);
    }
  }

  let timer = null;
  let failures = 0;
  let warned = false;
  async function loadStatus(first) {
    try {
      const data = await api("/api/status");
      failures = 0;
      warned = false;
      renderStatus(data);
    } catch (error) {
      failures += 1;
      if (first) toast(error.message, "error");
      else if (failures >= 2 && !warned) {
        warned = true;
        toast(`Pembaruan status gagal: ${error.message}`, "error", 8000);
      }
    } finally {
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (!document.hidden) loadStatus(false);
        else {
          timer = window.setTimeout(() => loadStatus(false), 5000);
        }
      }, 5000);
    }
  }

  async function savePrefs(event) {
    event.preventDefault();
    if (state.busy) return;
    state.busy = true;
    const original = el.prefsSave?.innerHTML || "";
    if (el.prefsSave) {
      el.prefsSave.disabled = true;
      el.prefsSave.textContent = "Menyimpan…";
    }
    try {
      const data = await api("/api/rdp/preferences", {
        method: "POST",
        body: {
          duration_minutes: el.select ? Number(el.select.value) : null,
          auto_run_enabled: Boolean(el.autoToggle?.checked),
        },
      });
      state.prefsTouched = false;
      if (el.prefsStatus) el.prefsStatus.textContent = data.message || "Pengaturan sesi disimpan.";
      toast(data.message || "Pengaturan sesi disimpan.", "success");
      await loadStatus(false);
    } catch (error) {
      toast(error.message || "Pengaturan sesi gagal disimpan.", "error");
    } finally {
      state.busy = false;
      if (el.prefsSave) {
        el.prefsSave.disabled = false;
        el.prefsSave.innerHTML = original;
      }
    }
  }

  async function savePersistent(event) {
    event.preventDefault();
    const enabled = Boolean(el.persistentToggle?.checked);
    const original = el.persistentSave?.innerHTML || "";
    if (el.persistentSave) {
      el.persistentSave.disabled = true;
      el.persistentSave.textContent = "Menyimpan…";
    }
    try {
      const data = await api("/api/persistent", { method: "POST", body: { enabled } });
      state.persistentDirty = false;
      syncPersistent(data.persistent);
      toast(data.message || "Pengaturan penyimpanan data disimpan.", "success");
      await loadStatus(false);
    } catch (error) {
      state.persistentDirty = false;
      toast(error.message || "Pengaturan penyimpanan data gagal disimpan.", "error");
    } finally {
      if (el.persistentSave) {
        el.persistentSave.disabled = false;
        el.persistentSave.innerHTML = original;
      }
    }
  }

  async function refreshPersistentSize() {
    if (el.persistentRefresh) el.persistentRefresh.disabled = true;
    try {
      const data = await api("/api/persistent?refresh=1");
      syncPersistent(data.persistent);
      toast("Ukuran data tersimpan diperbarui dari repository.", "success");
    } catch (error) {
      toast(error.message || "Ukuran data tersimpan gagal diperbarui.", "error");
    } finally {
      if (el.persistentRefresh) el.persistentRefresh.disabled = false;
    }
  }

  async function resetPersistent(event) {
    event.preventDefault();
    const confirmed = await confirmAction({
      title: "Reset data RDP tersimpan?",
      message:
        "Seluruh file di persistent-data/ pada repository Anda akan dihapus secara permanen dan tidak dapat dikembalikan. Data pengguna lain tidak terpengaruh.",
      accept: "Ya, reset permanen",
      danger: true,
    });
    if (!confirmed) return;
    const original = el.resetButton?.innerHTML || "";
    if (el.resetButton) {
      el.resetButton.disabled = true;
      el.resetButton.textContent = "Mereset…";
    }
    try {
      const data = await api("/api/persistent/reset", { method: "POST", body: { confirm: true } });
      if (el.resetConfirm) el.resetConfirm.checked = false;
      if (el.resetButton) el.resetButton.disabled = true;
      syncPersistent(data.persistent);
      toast(data.message || "Data RDP tersimpan berhasil direset.", "success");
      await loadStatus(false);
    } catch (error) {
      toast(error.message || "Reset data RDP gagal.", "error");
    } finally {
      if (el.resetButton) {
        el.resetButton.innerHTML = original;
        el.resetButton.disabled = !el.resetConfirm?.checked;
      }
    }
  }

  async function toggleReveal() {
    if (state.revealed) {
      state.revealed = false;
      state.password = null;
      updatePasswordLabel();
      return;
    }
    try {
      state.password = await ensurePassword();
      state.revealed = true;
      updatePasswordLabel();
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function displayed(field) {
    const selectors = { ip: "[data-conn-ip]", username: "[data-conn-username]", hostname: "[data-conn-hostname]", port: "[data-conn-port]", endpoint: "[data-conn-endpoint]" };
    const node = document.querySelector(selectors[field] || "");
    const text = node?.textContent?.trim() || "";
    return text && text !== "—" ? text : "";
  }

  async function copyField(field) {
    try {
      if (field === "password") {
        const shown = el.connPassword?.textContent?.trim() || "";
        const value = state.password || (shown && !shown.includes("••") ? shown : null) || (await ensurePassword());
        await copyText(value, "Password disalin.");
        return;
      }
      await copyText(state.connection?.[field] || displayed(field), "Disalin ke clipboard.");
    } catch (error) {
      toast(error.message, "error");
    }
  }

  async function copyAll() {
    try {
      const data = await api("/api/connection?reveal=1");
      const lines = [
        "Kochengsdex RDP",
        `Metode    : ${data.connection_mode === "gateway" ? "Public VPS Gateway (No Tailscale)" : "Tailscale"}`,
        `Host      : ${data.ip || "—"}`,
        `Port      : ${data.port || 3389}`,
        ...(data.endpoint ? [`IP:PORT   : ${data.endpoint}`] : []),
        `Username  : ${data.username || "—"}`,
        `Password  : ${data.password || "(hanya saat sesi aktif)"}`,
        `Hostname  : ${data.hostname || "—"}`,
        `Mulai     : ${formatDateTime(data.started_at)}`,
        `Berakhir  : ${formatDateTime(data.expires_at)}`,
        data.ip ? `Connect   : mstsc /v:${data.ip}:${data.port || 3389}` : "",
      ].filter(Boolean);
      await copyText(lines.join("\n"), "Semua informasi koneksi disalin.");
    } catch (error) {
      toast(error.message, "error");
    }
  }

  // Adopsi password hasil render server (sesi aktif) sebagai state awal.
  if (el.connPassword) {
    const rendered = el.connPassword.textContent.trim();
    if (rendered && !rendered.includes("••")) {
      state.password = rendered;
      state.revealed = true;
    }
  }

  el.select?.addEventListener("change", () => {
    state.prefsTouched = true;
    syncDurationChrome();
  });
  el.autoToggle?.addEventListener("change", () => {
    state.prefsTouched = true;
    syncDurationChrome();
  });
  el.prefsForm?.addEventListener("submit", savePrefs);

  el.persistentToggle?.addEventListener("change", () => {
    state.persistentDirty = true;
    const enabled = Boolean(el.persistentToggle.checked);
    if (el.persistentBadge) {
      el.persistentBadge.dataset.tone = enabled ? "ok" : "idle";
      el.persistentBadge.textContent = enabled ? "Aktif" : "Nonaktif";
    }
    show(el.persistentNote, !enabled);
  });
  el.persistentForm?.addEventListener("submit", savePersistent);
  el.persistentRefresh?.addEventListener("click", refreshPersistentSize);
  el.resetConfirm?.addEventListener("change", () => {
    if (el.resetButton) el.resetButton.disabled = !el.resetConfirm.checked;
  });
  el.resetForm?.addEventListener("submit", resetPersistent);

  el.connPassword?.addEventListener("click", toggleReveal);
  document.querySelector("[data-reveal-password]")?.addEventListener("click", toggleReveal);
  document.querySelectorAll("[data-copy-field]").forEach((b) => b.addEventListener("click", () => copyField(b.dataset.copyField)));
  document.querySelector("[data-copy-all]")?.addEventListener("click", copyAll);
  document.querySelector("[data-open-guide]")?.addEventListener("click", () => el.guide?.showModal());
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) loadStatus(false);
  });
  window.addEventListener("pageshow", () => loadStatus(false));
  window.setInterval(tickCountdown, 1000);

  syncDurationChrome();
  loadStatus(true);
})();
