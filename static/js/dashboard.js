/* Dashboard RDP control */
(function () {
  "use strict";

  if (!window.KDS) return;
  const { api, toast, confirmAction, copyText, setLogPaused, formatDateTime, formatDuration, statusTone, setText, show, parseDate } = window.KDS;

  const root = document.querySelector("[data-dashboard]");
  if (!root) return;

  const state = {
    status: null,
    connection: null,
    password: null,
    revealed: false,
    logs: null,
    logsSignature: "",
    logPaused: false,
    statusTimer: null,
    logTimer: null,
    ticking: null,
    busy: false,
    lastFailureKey: null,
    pollFailures: 0,
    pollWarned: false,
    autoRevealedFor: null,
    serverOffsetMs: 0,
    selectionTouched: false,
    modeTouched: false,
    persistentDirty: false,
    countdownTarget: null,
  };

  const el = {
    statusPill: document.querySelector("[data-status-pill]"),
    statusLabel: document.querySelector("[data-status-label]"),
    heading: document.querySelector("[data-status-heading]"),
    note: document.querySelector("[data-status-note]"),
    badge: document.querySelector("[data-status-badge]"),
    phases: document.querySelector("[data-phase-list]"),
    workflowLink: document.querySelector("[data-workflow-link]"),
    startBtn: document.querySelector('[data-action="start"]'),
    stopBtn: document.querySelector('[data-action="stop"]'),
    restartBtn: document.querySelector('[data-action="restart"]'),
    actionHint: document.querySelector("[data-action-hint]"),
    connBody: document.querySelector("[data-connection-body]"),
    connEmpty: document.querySelector("[data-connection-empty]"),
    connBadge: document.querySelector("[data-connection-badge]"),
    connPassword: document.querySelector("[data-conn-password]"),
    passwordHint: document.querySelector("[data-password-hint]"),
    activity: document.querySelector("[data-activity-list]"),
    logOutput: document.querySelector("[data-log-output]"),
    logMeta: document.querySelector("[data-log-meta]"),
    liveFlag: document.querySelector("[data-live-flag]"),
    logPause: document.querySelector("[data-log-pause]"),
    guide: document.querySelector("[data-guide-dialog]"),
    meter: document.querySelector("[data-session-meter]"),
    durationOptions: Array.from(document.querySelectorAll("[data-duration-option]")),
    durationSelected: document.querySelector("[data-duration-selected]"),
    durationHint: document.querySelector("[data-duration-hint]"),
    autoRunToggle: document.querySelector("[data-auto-run-toggle]"),
    autoRunStatus: document.querySelector("[data-auto-run-status]"),
    countdown: document.querySelector("[data-session-countdown]"),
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

  // Kesiapan START selalu diambil dari payload /api/status terbaru,
  // bukan dari atribut render awal halaman. Atribut server hanya fallback
  // sebelum respons pertama tiba, supaya halaman yang dibuka sebelum
  // konfigurasi disimpan (atau dipulihkan dari cache browser) tidak
  // menampilkan status konfigurasi yang sudah kedaluwarsa.
  function readyToStart() {
    const fromStatus = state.status?.config?.ready_to_start;
    if (typeof fromStatus === "boolean") return fromStatus;
    return root.dataset.ready === "true";
  }

  function missingItems() {
    const items = state.status?.config?.missing;
    return Array.isArray(items) ? items : [];
  }

  function missingSummary() {
    const labels = missingItems().map((item) => item.label);
    return labels.length ? labels.join(", ") : "konfigurasi RDP";
  }

  function session() {
    return state.status?.session || null;
  }

  function isActive() {
    return Boolean(session()?.active);
  }

  const AUTO_RUN_MINUTES = 360;

  function allowedDurations() {
    const list = state.status?.durations;
    if (Array.isArray(list) && list.length) return list;
    return [10, 20, 60, 120, 180, 240, 300, 360].map((m) => ({
      minutes: m,
      label: m % 60 === 0 ? `${m / 60} jam` : `${m} menit`,
    }));
  }

  function durationLabel(minutes) {
    const found = allowedDurations().find((d) => d.minutes === Number(minutes));
    if (found) return found.label;
    minutes = Number(minutes) || 0;
    return minutes % 60 === 0 && minutes ? `${minutes / 60} jam` : `${minutes} menit`;
  }

  function selectedDuration() {
    const checked = el.durationOptions.find((input) => input.checked);
    return checked ? Number(checked.value) : null;
  }

  function setSelectedDuration(minutes) {
    const exists = el.durationOptions.some((input) => Number(input.value) === Number(minutes));
    if (exists) {
      el.durationOptions.forEach((input) => {
        input.checked = Number(input.value) === Number(minutes);
      });
    }
    syncDurationChrome();
  }

  function syncDurationChrome() {
    const minutes = selectedDuration();
    if (el.durationSelected) {
      el.durationSelected.textContent = minutes ? `Terpilih: ${durationLabel(minutes)}` : "Belum dipilih";
    }
    if (el.autoRunToggle) {
      const sixHour = minutes === AUTO_RUN_MINUTES;
      el.autoRunToggle.disabled = !sixHour || isActive();
      if (!sixHour) el.autoRunToggle.checked = false;
    }
    syncAutoRunStatus();
  }

  function syncAutoRunStatus() {
    if (!el.autoRunStatus) return;
    const current = session();
    if (current && (isActive() || current.status === "expired" || current.auto_run_enabled)) {
      // Status sesi berjalan/kedaluwarsa berasal dari backend.
      const enabled = Boolean(current.auto_run_enabled);
      el.autoRunStatus.textContent = enabled
        ? `${current.auto_run_label || "Auto-run Enabled"} — sesi 6 jam dijalankan kembali otomatis setelah kedaluwarsa, setelah sesi sebelumnya berhenti.`
        : `${current.auto_run_label || "Auto-run Disabled"} — sesi ini tidak akan dijalankan ulang otomatis.`;
      if (el.autoRunToggle && isActive()) el.autoRunToggle.checked = enabled;
      return;
    }
    const minutes = selectedDuration();
    if (minutes !== AUTO_RUN_MINUTES) {
      el.autoRunStatus.textContent = "Auto-run Disabled — hanya tersedia bila durasi 6 jam dipilih.";
    } else if (el.autoRunToggle?.checked) {
      el.autoRunStatus.textContent = "Auto-run Enabled — sesi akan dijalankan kembali otomatis di backend setelah masa 6 jam habis.";
    } else {
      el.autoRunStatus.textContent = "Auto-run Disabled — aktifkan untuk restart otomatis setelah 6 jam.";
    }
  }

  function syncRunControls(data) {
    const current = data.session || null;
    const active = Boolean(current?.active);
    const config = data.config || {};
    // Pilihan pengguna sebelum RUN tidak boleh ditimpa polling status;
    // hanya adopsi nilai server sebelum pengguna menyentuh kontrol, atau
    // selalu saat sesi aktif (kontrol terkunci pada durasi sesi berjalan).
    if (active && current?.duration_minutes) {
      state.selectionTouched = false;
      setSelectedDuration(current.duration_minutes);
    } else if (!state.selectionTouched) {
      const wanted = current?.duration_minutes || data.default_duration_minutes || null;
      if (wanted) setSelectedDuration(wanted);
      else if (typeof config.session_minutes === "number") {
        const configured = config.session_minutes;
        const presets = allowedDurations().map((d) => d.minutes).sort((a, b) => a - b);
        const pick = presets.find((m) => m >= configured) ?? presets[presets.length - 1];
        if (pick) setSelectedDuration(pick);
      }
    }
    const controlsDisabled = active;
    el.durationOptions.forEach((input) => {
      input.disabled = controlsDisabled;
    });
    if (el.durationHint) {
      el.durationHint.textContent = active
        ? "Sesi sedang berjalan — durasi di kunci pada pilihan saat sesi dimulai. Pilihan baru berlaku pada START berikutnya."
        : "Durasi dihitung dari waktu server sejak RDP dijalankan, tersimpan di backend, dan sesi berhenti otomatis saat habis — termasuk setelah halaman dimuat ulang.";
    }
    syncDurationChrome();
    // Halaman Kontrol: ringkasan durasi yang akan dipakai (sesi berjalan
    // bila ada, selain itu preferensi dari halaman RDP).
    const runDurationText =
      current?.duration_label ||
      config.preferred_duration_label ||
      (config.preferred_duration_minutes ? durationLabel(config.preferred_duration_minutes) : null);
    if (runDurationText) {
      setText("[data-run-duration]", runDurationText + (!active && config.preferred_auto_run_enabled ? " + auto-run" : ""));
      setText("[data-run-duration-summary]", current?.duration_label || config.preferred_duration_label || runDurationText);
    }
    const modeNow = current?.connection_mode || config.preferred_connection_mode || "tailscale";
    setText("[data-run-mode-label]", modeNow === "gateway" ? "Public VPS Gateway" : "Tailscale");
    if (!state.modeTouched) {
      document.querySelectorAll("[data-run-mode-input]").forEach((input) => {
        input.checked = input.value === modeNow;
        input.disabled = active || (input.value === "gateway" && !data.gateway?.configured && config.gateway && !config.gateway.configured);
      });
    }
    if (el.persistentApplyNote) {
      el.persistentApplyNote.textContent = active
        ? "Perubahan penyimpanan berlaku pada sesi berikutnya (sesi berjalan tidak berubah)."
        : "";
    }
  }

  function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${(value / (1024 * 1024)).toFixed(2)} MB`;
  }

  function syncPersistentControls(payload) {
    if (!payload) return;
    const enabled = Boolean(payload.enabled);
    if (el.persistentBadge) {
      el.persistentBadge.dataset.tone = enabled ? "ok" : "idle";
      el.persistentBadge.textContent = enabled ? "Aktif" : "Nonaktif";
    }
    if (el.persistentToggle && !state.persistentDirty) {
      el.persistentToggle.checked = enabled;
    }
    show(el.persistentNote, !enabled);
    const storageId = payload.storage_id || "";
    setText("[data-persistent-storage-id]", storageId ? `${storageId.slice(0, 12)}…` : "Belum dibuat");
    const count = payload.file_count;
    const sizeText = count == null && payload.size_bytes == null
      ? "—"
      : `${count ?? 0} file · ${formatBytes(payload.size_bytes || 0)}${payload.size_truncated ? " (parsial)" : ""}`;
    setText("[data-persistent-size]", sizeText);
    setText("[data-persistent-sync]", payload.last_sync_at ? formatDateTime(payload.last_sync_at) : "—");
  }

  function formatCountdown(totalSeconds) {
    const seconds = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
  }

  function tickCountdown() {
    const current = session();
    if (!current?.expires_at) {
      if (el.countdown) el.countdown.textContent = "—";
      return;
    }
    // Waktu tersisa dari expires_at versi server dikoreksi offset jam
    // server terhadap jam browser saat payload diterima, sehingga refresh
    // halaman atau jam perangkat yang meleset tidak mengubah countdown.
    const expiresMs = new Date(current.expires_at).getTime();
    if (Number.isNaN(expiresMs)) return;
    const remaining = Math.max(0, (expiresMs - (Date.now() + state.serverOffsetMs)) / 1000);
    const label = `${formatCountdown(remaining)} tersisa`;
    if (el.countdown) el.countdown.textContent = current.active ? label : "Berakhir";
    if (state.connection?.active) {
      setText("[data-conn-remaining]", `${formatCountdown(remaining)} (${formatDuration(remaining)})`);
    }
  }

  function syncSetupCallout(config) {
    if (typeof config.ready_to_start === "boolean") {
      root.dataset.ready = String(config.ready_to_start);
    }
    if (typeof config.configured === "boolean") {
      root.dataset.configured = String(config.configured);
    }
    const missing = Array.isArray(config.missing) ? config.missing : [];
    const callout = document.querySelector("[data-setup-callout]");
    const onboarding = document.querySelector("[data-onboarding]");
    if (callout) {
      callout.hidden = missing.length === 0;
      if (onboarding) onboarding.hidden = missing.length === 0;
      const list = callout.querySelector("[data-missing-list]");
      if (list && missing.length) {
        list.innerHTML = "";
        for (const item of missing) {
          const li = document.createElement("li");
          const link = document.createElement("a");
          link.href = `/settings${item.href || ""}`;
          link.textContent = item.label;
          li.appendChild(link);
          list.appendChild(li);
        }
      }
    }
  }

  function renderStatus(data) {
    state.status = data;
    const serverNow = parseDate(data.server_time);
    if (serverNow) state.serverOffsetMs = serverNow.getTime() - Date.now();
    const updatedAt = serverNow;
    setText(
      "[data-last-updated]",
      `Diperbarui ${updatedAt ? updatedAt.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "Asia/Jakarta" }) : ""} WIB`
    );
    const current = data.session;
    const tone = statusTone(current);
    const active = Boolean(current && current.active);

    if (el.statusPill) {
      el.statusPill.dataset.tone = tone;
      setText("[data-status-label]", current ? current.status_label : "Belum ada sesi", el.statusPill);
    }
    setText("[data-status-heading]", current ? current.status_label : "Siap memulai sesi baru");
    setText(
      "[data-status-note]",
      current
        ? current.error || current.progress_note || "Status diperbarui otomatis dari GitHub Actions."
        : "Tekan START RDP untuk membuat repository privat, mengunggah proyek Kochengsdex, dan menjalankan workflow."
    );
    if (el.badge) {
      el.badge.dataset.tone = tone;
      el.badge.textContent = current ? String(current.status || "idle").toUpperCase() : "IDLE";
    }

    renderPhases(data.phases || []);
    renderActivity(data.activity || []);
    renderRepository(data.config || {});
    renderSessionMeta(current, data.config || {});
    syncRunControls(data);
    syncPersistentControls(data.persistent || null);
    tickCountdown();

    // Kegagalan sesi (termasuk provisioning yang gagal di background)
    // selalu muncul sebagai notifikasi, sekali per sesi+pesan.
    if (
      current &&
      (current.conclusion === "failure" ||
        current.conclusion === "startup_failure" ||
        (current.status === "completed" && current.error))
    ) {
      const failureKey = `${current.id}:${current.error || current.conclusion}`;
      if (state.lastFailureKey !== failureKey) {
        state.lastFailureKey = failureKey;
        toast(current.error || "Sesi RDP gagal. Buka Live Monitor untuk melihat log workflow.", "error", 10000);
      }
    }

    const ready = readyToStart();
    const canStart = !active && !state.busy;
    const canStop = active && !state.busy;
    const canRestart = ready && !state.busy && current?.status !== "provisioning";
    if (el.startBtn) el.startBtn.disabled = !canStart;
    if (el.stopBtn) el.stopBtn.disabled = !canStop;
    if (el.restartBtn) el.restartBtn.disabled = !canRestart;

    syncSetupCallout(data.config || {});

    if (el.workflowLink) {
      show(el.workflowLink, Boolean(current && current.workflow_url));
      if (current && current.workflow_url) el.workflowLink.href = current.workflow_url;
    }

    if (el.actionHint) {
      el.actionHint.textContent = !ready
        ? `Konfigurasi belum lengkap: ${missingSummary()}. Lengkapi di Settings.`
        : active
          ? "STOP mengirim permintaan ke GitHub dan menunggu konfirmasi sebelum sesi dinyatakan berhenti."
          : "START membuat repository privat (jika belum ada), mengatur secrets, lalu menjalankan workflow.";
    }

    if (current && current.connection_ready && el.connBody) {
      loadConnection();
    } else if (current && current.connection_ready && !el.connBody) {
      // Halaman Kontrol tidak menampilkan kartu koneksi; tidak perlu memuat
      // detail koneksi/password di sini.
    } else {
      state.connection = null;
      state.password = null;
      state.revealed = false;
      show(el.connBody, false);
      show(el.connEmpty, true);
      if (el.connBadge) {
        el.connBadge.dataset.tone = "idle";
        el.connBadge.textContent = "Menunggu";
      }
    }

    scheduleLogs(Boolean(current));
  }

  function renderPhases(phases) {
    if (!el.phases) return;
    const buttons = new Map(phases.map((phase) => [phase.key, phase]));
    el.phases.querySelectorAll("[data-phase-key]").forEach((node) => {
      const phase = buttons.get(node.dataset.phaseKey);
      if (!phase) return;
      node.dataset.state = phase.state;
      const label = node.querySelector(".phase-state");
      if (label) {
        label.textContent =
          phase.state === "done"
            ? "Selesai"
            : phase.state === "active"
              ? "Berjalan"
              : phase.state === "error"
                ? "Gagal"
                : "Menunggu";
      }
    });
  }

  function renderActivity(items) {
    if (!el.activity) return;
    // Dedupe berdasarkan id baris activity_logs bila tersedia: snapshot
    // dari server adalah sumber kebenaran, duplikat id dibuang agar item
    // yang sama tidak pernah tampil dua kali.
    const seen = new Set();
    items = (items || []).filter((item) => {
      if (item.id == null) return true;
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    });
    el.activity.innerHTML = "";
    if (!items.length) {
      const empty = document.createElement("li");
      empty.className = "timeline-empty";
      empty.textContent = "Belum ada aktivitas.";
      el.activity.appendChild(empty);
      return;
    }
    for (const item of items) {
      const li = document.createElement("li");
      li.className = "timeline-item";
      li.dataset.level = item.level || "info";
      const dot = document.createElement("span");
      dot.className = "timeline-dot";
      const body = document.createElement("div");
      const text = document.createElement("p");
      text.textContent = item.message || "";
      const meta = document.createElement("small");
      meta.textContent = `${formatDateTime(item.created_at)} · ${item.source || "system"}`;
      body.append(text, meta);
      li.append(dot, body);
      el.activity.appendChild(li);
    }
  }

  function renderRepository(config) {
    setText("[data-repo-name]", config.repo_full_name || "Belum dikonfigurasi");
    setText("[data-repo-state]", config.setup_state || "pending");
    setText("[data-token-source]", String(config.credentials?.github_source || "belum ada").toUpperCase());
    const badge = document.querySelector("[data-repo-badge]");
    if (badge) {
      badge.textContent = config.repo_visibility === "public" ? "Publik" : config.repo_visibility === "private" ? "Privat" : "—";
    }
    const repoLink = document.querySelector("[data-repo-link]");
    if (repoLink) {
      show(repoLink, Boolean(config.repo_url));
      if (config.repo_url) repoLink.href = config.repo_url;
    }
    if (el.workflowLink && !session()?.workflow_url && config.repo_url) {
      el.workflowLink.href = `${config.repo_url}/actions`;
    }
  }

  function renderSessionMeta(current, config) {
    setText("[data-session-run]", current?.run_id ? `#${current.run_id}` : "—");
    setText("[data-session-started]", current ? formatDateTime(current.started_at) : "—");
    setText("[data-session-expires]", current ? formatDateTime(current.expires_at) : "—");
    const durationText =
      current?.duration_label || `${durationLabel(current?.duration_minutes || selectedDuration() || config.session_minutes || 350)}`;
    setText("[data-session-duration]", durationText);
    setText("[data-session-limit]", durationText);

    if (!el.meter) return;
    if (!current || !current.started_at || !current.expires_at) {
      el.meter.style.width = "0%";
      return;
    }
    const started = new Date(current.started_at).getTime();
    const expires = new Date(current.expires_at).getTime();
    const now = Date.now();
    const total = Math.max(1, expires - started);
    const used = Math.min(total, Math.max(0, now - started));
    el.meter.style.width = `${Math.round((used / total) * 100)}%`;
  }

  async function loadStatus(first = false) {
    try {
      const data = await api("/api/status");
      state.pollFailures = 0;
      state.pollWarned = false;
      renderStatus(data);
    } catch (error) {
      state.pollFailures += 1;
      if (first) {
        toast(error.message, "error");
      } else if (state.pollFailures >= 2 && !state.pollWarned) {
        state.pollWarned = true;
        toast(`Pembaruan status gagal: ${error.message}`, "error", 8000);
      }
    } finally {
      if (state.statusTimer) window.clearTimeout(state.statusTimer);
      state.statusTimer = window.setTimeout(() => {
        if (!document.hidden) loadStatus(false);
        else scheduleStatus();
      }, 5000);
    }
  }

  function scheduleStatus(delay = 5000) {
    if (state.statusTimer) window.clearTimeout(state.statusTimer);
    state.statusTimer = window.setTimeout(() => {
      if (!document.hidden) loadStatus(false);
      else scheduleStatus();
    }, delay);
  }

  async function loadConnection() {
    try {
      const data = await api("/api/connection");
      state.connection = data;
      renderConnection(data);
    } catch (error) {
      if (el.connEmpty) {
        show(el.connBody, false);
        show(el.connEmpty, true);
      }
    }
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
    setText("[data-conn-mode]", data.connection_mode === "gateway" ? "Public VPS Gateway" : "Tailscale");
    setText("[data-gw-endpoint]", data.endpoint || (data.ip && data.port ? `${data.ip}:${data.port}` : "—"));
    document.querySelectorAll("[data-gateway-field]").forEach((node) => {
      node.hidden = !isGateway;
    });
    setText("[data-conn-ip]", data.ip || "—");
    setText("[data-conn-hostname]", data.hostname || "—");
    setText("[data-conn-port]", data.port || 3389);
    setText("[data-conn-username]", data.username || "—");
    setText("[data-conn-started]", formatDateTime(data.started_at));
    setText("[data-conn-expires]", formatDateTime(data.expires_at));
    setText("[data-conn-remaining]", data.active ? formatDuration(data.remaining_seconds) : "Sesi berakhir");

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

    // Identitas koneksi (termasuk password milik pemilik sesi) ditampilkan
    // jelas begitu sesi aktif — tanpa klik tambahan — lewat endpoint reveal
    // yang sama (tercatat di audit). Tombol mata tetap bisa menyembunyikan.
    if (data.active && !state.password) {
      const revealKey = `${data.ip}:${data.expires_at}`;
      if (state.autoRevealedFor !== revealKey) {
        state.autoRevealedFor = revealKey;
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

  function updatePasswordLabel() {
    if (!el.connPassword) return;
    if (state.revealed && state.password) {
      el.connPassword.textContent = state.password;
      el.connPassword.title = "Klik untuk menyembunyikan";
    } else {
      el.connPassword.textContent = "••••••••••";
      el.connPassword.title = "";
    }
    if (el.passwordHint) {
      el.passwordHint.textContent = isActive()
        ? "Password hanya ditampilkan kepada pemilik sesi yang terautentikasi."
        : "Password disembunyikan karena sesi tidak aktif.";
    }
  }

  async function revealPassword() {
    if (state.revealed) {
      state.revealed = false;
      state.password = null;
      updatePasswordLabel();
      return;
    }
    try {
      const data = await api("/api/connection?reveal=1");
      if (data.password) {
        state.password = data.password;
        state.revealed = true;
        updatePasswordLabel();
        toast("Password ditampilkan. Jangan bagikan ke orang lain.", "info");
      } else {
        toast("Password hanya tersedia saat sesi RDP aktif.", "error");
      }
    } catch (error) {
      toast(error.message, "error");
    }
  }

  async function ensurePassword() {
    if (state.password) return state.password;
    const data = await api("/api/connection?reveal=1");
    if (!data.password) throw new Error("Password hanya tersedia saat sesi RDP aktif.");
    state.password = data.password;
    return state.password;
  }

  // Teks yang sedang ditampilkan di kartu identitas adalah nilai yang
  // harus disalin pengguna. Rendering server / polling terakhir bisa
  // lebih baru daripada state sesaat, jadi baca DOM dulu sebagai
  // fallback bila state belum terisi.
  function displayedValue(field) {
    const selectors = {
      ip: "[data-conn-ip]",
      username: "[data-conn-username]",
      hostname: "[data-conn-hostname]",
      port: "[data-conn-port]",
    };
    const node = selectors[field] ? document.querySelector(selectors[field]) : null;
    const text = node?.textContent?.trim() || "";
    return text && text !== "—" ? text : "";
  }

  async function copyField(field) {
    try {
      if (field === "password") {
        const displayed = el.connPassword?.textContent?.trim() || "";
        const password =
          state.password || (displayed && !displayed.includes("••") ? displayed : null) || (await ensurePassword());
        await copyText(password, "Password disalin.");
        return;
      }
      const value = state.connection?.[field] || displayedValue(field);
      await copyText(value ? String(value) : "", "Disalin ke clipboard.");
    } catch (error) {
      toast(error.message, "error");
    }
  }

  async function copyAll() {
    try {
      const data = await api("/api/connection?reveal=1");
      const lines = [
        "Kochengsdex RDP",
        `Host      : ${data.ip || "—"}`,
        `Port      : ${data.port || 3389}`,
        `Username  : ${data.username || "—"}`,
        `Password  : ${data.password || "(hanya saat sesi aktif)"}`,
        `Hostname  : ${data.hostname || "—"}`,
        `Mulai     : ${formatDateTime(data.started_at)}`,
        `Berakhir  : ${formatDateTime(data.expires_at)}`,
        data.ip ? `Connect   : mstsc /v:${data.ip}:${data.port || 3389}` : "",
      ].filter(Boolean);
      await window.KDS.copyText(lines.join("\n"), "Semua informasi koneksi disalin.");
    } catch (error) {
      toast(error.message, "error");
    }
  }

  async function runAction(action, button) {
    if (state.busy) return;
    if ((action === "start" || action === "restart") && !readyToStart()) {
      toast(`Konfigurasi belum lengkap: ${missingSummary()}. Lengkapi dulu di Settings.`, "error");
      return;
    }

    // Busy + label loading dipasang SEBELUM dialog konfirmasi agar klik
    // tidak pernah terasa mati: setiap jalur keluar (batal, sukses,
    // error, timeout) melewati finally yang memulihkan tombol dan
    // menampilkan pesan.
    state.busy = true;
    const originalLabel = button?.dataset.label || button?.innerHTML || "";
    if (button) {
      button.dataset.label = originalLabel;
      button.textContent = "Memproses…";
      button.setAttribute("aria-busy", "true");
    }
    if (el.startBtn) el.startBtn.disabled = true;
    if (el.stopBtn) el.stopBtn.disabled = true;
    if (el.restartBtn) el.restartBtn.disabled = true;

    const runSelection = {
      duration_minutes: selectedDuration(),
      auto_run_enabled: Boolean(selectedDuration() === AUTO_RUN_MINUTES && el.autoRunToggle?.checked),
      persistent_enabled: Boolean(el.persistentToggle?.checked),
      connection_mode: document.querySelector("[data-run-mode-input]:checked")?.value || null,
    };
    const hasRunControls = el.durationOptions.length > 0;
    const modeSummary =
      action === "stop" || !runSelection.connection_mode
        ? ""
        : runSelection.connection_mode === "gateway"
          ? " Metode: Public VPS Gateway (tanpa Tailscale)."
          : " Metode: Tailscale (Recommended).";
    const runSummary =
      action === "stop"
        ? ""
        : !hasRunControls
          ? ` Durasi dan auto-run mengikuti pengaturan tersimpan di halaman RDP.${modeSummary}`
          : ` Durasi terpilih: ${durationLabel(runSelection.duration_minutes)}.${modeSummary}` +
            (runSelection.auto_run_enabled ? " Auto-run aktif untuk durasi 6 jam." : "") +
            (runSelection.persistent_enabled
              ? " Penyimpanan data RDP aktif: data akan di-restore dari repository Anda."
              : " Penyimpanan data RDP nonaktif: data tersimpan tidak dipakai sesi ini.");
    try {
      const confirmed = await confirmAction({
        title:
          action === "start" ? "Mulai sesi RDP?" : action === "stop" ? "Hentikan sesi RDP?" : "Restart sesi RDP?",
        message:
          action === "start"
            ? `Panel akan membuat repository privat, mengunggah proyek Kochengsdex, mengatur secrets, dan menjalankan workflow.${runSummary} Proses ini menggunakan kuota GitHub Actions Anda.`
            : action === "stop"
              ? "Panel akan meminta GitHub membatalkan workflow dan menonaktifkan auto-run sesi ini. Status baru dinyatakan berhenti setelah GitHub mengonfirmasi."
              : `Sesi aktif akan dihentikan terlebih dahulu, lalu workflow baru dijalankan.${runSummary} Restart hanya berhasil jika GitHub mengonfirmasi sesi lama berhenti.`,
        accept: action === "start" ? "Ya, mulai" : action === "stop" ? "Ya, hentikan" : "Ya, restart",
        danger: action === "stop",
      });
      if (!confirmed) return;

      // Halaman Kontrol tidak memuat pemilih durasi: body kosong membuat
      // backend memakai preferensi tersimpan dari halaman RDP. Metode
      // koneksi dari halaman ini selalu dikirim eksplisit bila dipilih.
      const hasRunControls = el.durationOptions.length > 0;
      const controlBody = hasRunControls
        ? runSelection
        : runSelection.connection_mode
          ? { connection_mode: runSelection.connection_mode }
          : {};
      const data = await api(`/api/${action}`, {
        method: "POST",
        body: action === "stop" ? {} : controlBody,
      });
      toast(data.message || "Permintaan dikirim.", action === "stop" && !data.confirmed ? "info" : "success");
      if (action === "stop" && data.confirmed) await loadConnectionAfterStop();
      await loadStatus(false);
      await loadLogs(true);
    } catch (error) {
      toast(error?.message || "Terjadi kesalahan saat menjalankan aksi. Coba lagi.", "error");
    } finally {
      state.busy = false;
      if (button) {
        button.innerHTML = button.dataset.label || originalLabel;
        button.removeAttribute("aria-busy");
      }
      if (action !== "stop") {
        // Pilihan yang baru saja dijalankan kini menjadi milik sesi
        // berjalan; polling berikutnya mengunci kontrol pada sesi aktif.
        state.selectionTouched = false;
      }
      if (state.status) renderStatus(state.status);
    }
  }

  async function savePersistent(event) {
    event.preventDefault();
    if (!el.persistentToggle) return;
    const enabled = Boolean(el.persistentToggle.checked);
    const original = el.persistentSave?.innerHTML || "";
    if (el.persistentSave) {
      el.persistentSave.disabled = true;
      el.persistentSave.textContent = "Menyimpan…";
    }
    try {
      const data = await api("/api/persistent", { method: "POST", body: { enabled } });
      state.persistentDirty = false;
      syncPersistentControls(data.persistent);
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
      syncPersistentControls(data.persistent);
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
      syncPersistentControls(data.persistent);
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

  async function loadConnectionAfterStop() {
    try {
      const data = await api("/api/connection");
      state.connection = data;
      renderConnection(data);
    } catch (error) {
      /* diam: status utama tetap diperbarui */
    }
  }

  function scheduleLogs(hasSession) {
    if (state.logTimer) window.clearTimeout(state.logTimer);
    if (!hasSession || !el.logOutput) return;
    const delay = isActive() ? 5000 : 15000;
    state.logTimer = window.setTimeout(async () => {
      if (!document.hidden) {
        await loadLogs(false);
        scheduleLogs(true);
      } else {
        scheduleLogs(true);
      }
    }, delay);
  }

  function classifyLine(line) {
    if (/\[redacted\]|error|failed|exception|throw|fatal/i.test(line)) return "is-error";
    if (/warning|warn:/i.test(line)) return "is-warn";
    if (/CONNECTION READY|Desktop is live|Tailnet address|Remote Desktop is listening/i.test(line)) return "is-marker";
    if (/==>|\[Kochengsdex\]/i.test(line)) return "is-ok";
    return "";
  }

  async function loadLogs(force) {
    if (state.logPaused && !force) return;
    try {
      const data = await api("/api/logs");
      state.logs = data;
      renderLogs(data, force);
    } catch (error) {
      if (force) toast(error.message, "error");
      if (el.logOutput && !state.logs?.available) {
        el.logOutput.innerHTML = "";
        const placeholder = document.createElement("span");
        placeholder.className = "log-placeholder";
        placeholder.textContent = error.message;
        el.logOutput.appendChild(placeholder);
      }
    }
  }

  function logSignature(data) {
    const lines = data.lines || [];
    return [data.available ? "1" : "0", data.run_id || "", data.line_count ?? lines.length, lines.length, lines[0] || "", lines[lines.length - 1] || "", data.message || ""].join("|");
  }

  function renderLogs(data, forceRender = false) {
    if (!el.logOutput) return;
    // Saat pause aktif tampilan dibekukan: payload terbaru tidak
    // digambar sampai pengguna menekan lanjut (loadLogs juga berhenti
    // mengambil data baru selama pause kecuali dipaksa refresh).
    if (state.logPaused && !forceRender) return;
    const signature = logSignature(data);
    if (signature === state.logsSignature && el.logOutput.children.length) return;
    state.logsSignature = signature;
    el.logOutput.innerHTML = "";
    if (!data.available) {
      const placeholder = document.createElement("span");
      placeholder.className = "log-placeholder";
      placeholder.textContent = data.message || "Log belum tersedia.";
      el.logOutput.appendChild(placeholder);
    } else {
      const fragment = document.createDocumentFragment();
      for (const line of data.lines || []) {
        const span = document.createElement("span");
        span.className = `log-line ${classifyLine(line)}`.trim();
        span.textContent = line || " ";
        fragment.appendChild(span);
        fragment.appendChild(document.createTextNode("\n"));
      }
      el.logOutput.appendChild(fragment);
      if (!state.logPaused) el.logOutput.scrollTop = el.logOutput.scrollHeight;
    }
    if (el.logMeta) {
      el.logMeta.textContent = data.available
        ? `Run #${data.run_id || "—"} · ${data.line_count ?? (data.lines || []).length} baris${data.truncated ? " (dipotong)" : ""}`
        : data.message || "Menunggu workflow";
    }
    if (el.liveFlag) {
      el.liveFlag.dataset.tone = isActive() && !state.logPaused ? "active" : "idle";
    }
  }

  function bind() {
    document.querySelectorAll("[data-action-form]").forEach((actionForm) => {
      actionForm.addEventListener("submit", (event) => {
        event.preventDefault();
        // Satu form launch berisi START/STOP/RESTART (formaction native);
        // aksi ditentukan tombol penekan (submitter), dengan fallback
        // tombol start untuk browser lama tanpa event.submitter.
        const button = event.submitter || actionForm.querySelector('button[data-action="start"]');
        const action = button?.dataset.action || actionForm.dataset.actionForm || "start";
        runAction(action, button);
      });
    });

    el.durationOptions.forEach((input) => {
      input.addEventListener("change", () => {
        state.selectionTouched = true;
        syncDurationChrome();
      });
    });
    document.querySelectorAll("[data-run-mode-input]").forEach((input) => {
      input.addEventListener("change", () => {
        state.modeTouched = true;
        setText("[data-run-mode-label]", input.checked && input.value === "gateway" ? "Public VPS Gateway" : "Tailscale");
      });
    });
    el.autoRunToggle?.addEventListener("change", () => {
      state.selectionTouched = true;
      syncAutoRunStatus();
    });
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
    el.logPause?.addEventListener("click", () => {
      // Pause hanya membekukan tampilan log di browser ini. Workflow di
      // GitHub tidak pernah diberi perintah berhenti dari tombol ini.
      state.logPaused = !state.logPaused;
      setLogPaused(el.logPause, state.logPaused);
      toast(
        state.logPaused
          ? "Tampilan log dijeda. Workflow tetap berjalan."
          : "Tampilan log dilanjutkan; log terbaru dimuat.",
        "info",
        2200
      );
      if (!state.logPaused) {
        state.logsSignature = "";
        loadLogs(false);
      }
      if (el.liveFlag) el.liveFlag.dataset.tone = isActive() && !state.logPaused ? "active" : "idle";
    });

    document.querySelectorAll("[data-copy-field]").forEach((button) => {
      button.addEventListener("click", () => copyField(button.dataset.copyField));
    });
    document.querySelector("[data-copy-all]")?.addEventListener("click", copyAll);
    el.connPassword?.addEventListener("click", revealPassword);
    document.querySelector("[data-reveal-password]")?.addEventListener("click", revealPassword);

    document.querySelector("[data-refresh-status]")?.addEventListener("click", () => {
      loadStatus(false);
      loadLogs(true);
    });

    document.querySelector("[data-open-guide]")?.addEventListener("click", () => {
      el.guide?.showModal();
    });

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        loadStatus(false);
        loadLogs(false);
      }
    });

    // Halaman yang dipulihkan dari cache browser (Back/Forward) tidak
    // menjalankan ulang skrip; muat ulang status agar tidak menampilkan
    // konfigurasi/sesi kedaluwarsa.
    window.addEventListener("pageshow", () => {
      loadStatus(false);
      loadLogs(false);
    });

    state.ticking = window.setInterval(tickCountdown, 1000);
    syncDurationChrome();
    // Badge/note awal mengikuti checkbox hasil render server; teks ukuran
    // server tidak disentuh sampai payload status pertama tiba.
    if (el.persistentBadge && el.persistentToggle) {
      el.persistentBadge.dataset.tone = el.persistentToggle.checked ? "ok" : "idle";
      el.persistentBadge.textContent = el.persistentToggle.checked ? "Aktif" : "Nonaktif";
    }
    show(el.persistentNote, !el.persistentToggle?.checked);
  }

  // Adopsi password yang sudah dirender server (sesi aktif) sebagai state
  // revealed agar tidak kembali tertutup oleh render polling pertama.
  if (el.connPassword) {
    const rendered = el.connPassword.textContent.trim();
    if (rendered && !rendered.includes("••")) {
      state.password = rendered;
      state.revealed = true;
    }
  }

  bind();
  loadStatus(true);
  loadLogs(true);
})();
