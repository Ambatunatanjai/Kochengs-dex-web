/* Repository overview */
(function () {
  "use strict";

  if (!window.KDS) return;
  const { api, toast, confirmAction, formatDateTime } = window.KDS;
  const page = document.querySelector("[data-repository-page]");
  if (!page) return;

  const runTone = (run) => {
    if (run.status === "in_progress") return "active";
    if (run.status === "queued" || run.status === "waiting") return "warn";
    if (run.conclusion === "success") return "ok";
    if (["failure", "timed_out", "startup_failure"].includes(run.conclusion)) return "error";
    return "idle";
  };

  function setText(selector, value) {
    const node = document.querySelector(selector);
    if (node) node.textContent = value == null || value === "" ? "—" : value;
  }

  function renderRuns(runs) {
    const list = document.querySelector("[data-run-list]");
    if (!list) return;
    list.innerHTML = "";
    if (!runs || !runs.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state compact";
      const text = document.createElement("p");
      text.textContent = "Belum ada workflow run.";
      empty.appendChild(text);
      list.appendChild(empty);
      return;
    }
    for (const run of runs) {
      const item = document.createElement("div");
      item.className = "run-item";

      const left = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = `#${run.id} · ${run.display_title || "Kochengsdex RDP Session"}`;
      const meta = document.createElement("div");
      meta.className = "run-meta";
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.dataset.tone = runTone(run);
      badge.textContent = run.status === "completed" ? run.conclusion || "completed" : run.status;
      const time = document.createElement("small");
      time.textContent = formatDateTime(run.created_at);
      meta.append(badge, time);
      left.append(title, meta);

      const right = document.createElement("div");
      right.className = "run-meta";
      if (run.html_url) {
        const link = document.createElement("a");
        link.className = "btn btn-link";
        link.href = run.html_url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Buka";
        right.appendChild(link);
      }
      item.append(left, right);
      list.appendChild(item);
    }
  }

  function renderOverview(data) {
    const loading = document.querySelector("[data-repo-loading]");
    if (loading) loading.hidden = true;
    const errorNode = document.querySelector("[data-repo-error]");
    if (errorNode) {
      errorNode.hidden = !data.error;
      errorNode.textContent = data.error || "";
    }
    if (!data.configured) return;

    setText("[data-repo-title]", data.full_name);
    setText("[data-repo-owner]", data.owner ? `@${data.owner}` : "—");
    setText("[data-repo-branch]", data.default_branch || "—");
    setText("[data-repo-pushed]", data.pushed_at ? formatDateTime(data.pushed_at) : "—");
    setText("[data-repo-size]", data.size_kb ? `${data.size_kb} KB` : "—");
    setText("[data-repo-setup]", document.querySelector("[data-repo-setup]")?.textContent || "provisioned");

    const visibility = document.querySelector("[data-repo-visibility]");
    if (visibility) {
      visibility.textContent = data.visibility === "public" ? "Publik" : "Privat";
    }
    const openRepo = document.querySelector("[data-open-repo]");
    if (openRepo && data.html_url) {
      openRepo.hidden = false;
      openRepo.href = data.html_url;
    }
    const actionsLink = document.querySelector("[data-actions-link]");
    if (actionsLink && data.actions_url) actionsLink.href = data.actions_url;
    const workflowLink = document.querySelector("[data-workflow-link]");
    if (workflowLink && data.html_url) {
      workflowLink.href = `${data.html_url}/actions/workflows/kochengsdex-rdp.yml`;
    }
    renderRuns(data.runs || []);
  }

  function renderActivity(items) {
    const list = document.querySelector("[data-activity-list]");
    if (!list) return;
    // Snapshot server adalah sumber kebenaran; buang id duplikat agar
    // item yang sama tidak pernah tampil dua kali setelah polling.
    const seen = new Set();
    items = (items || []).filter((item) => {
      if (item.id == null) return true;
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    });
    list.innerHTML = "";
    if (!items.length) {
      const empty = document.createElement("li");
      empty.className = "timeline-empty";
      empty.textContent = "Belum ada aktivitas.";
      list.appendChild(empty);
      return;
    }
    for (const item of items) {
      const li = document.createElement("li");
      li.className = "timeline-item";
      li.dataset.level = item.level || "info";
      const dot = document.createElement("span");
      dot.className = "timeline-dot";
      const body = document.createElement("div");
      const message = document.createElement("p");
      message.textContent = item.message || "";
      const meta = document.createElement("small");
      meta.textContent = `${formatDateTime(item.created_at)} · ${item.source || "system"}`;
      body.append(message, meta);
      li.append(dot, body);
      list.appendChild(li);
    }
  }

  async function loadRepository(force = false) {
    const loading = document.querySelector("[data-repo-loading]");
    if (loading) loading.hidden = false;
    try {
      const data = await api(`/api/repository${force ? "?refresh=1" : ""}`);
      renderOverview(data);
    } catch (error) {
      const errorNode = document.querySelector("[data-repo-error]");
      if (errorNode) {
        errorNode.hidden = false;
        errorNode.textContent = error.message;
      }
      toast(error.message, "error");
      if (loading) loading.hidden = true;
    }
  }

  let activityInFlight = false;

  async function loadActivity() {
    if (activityInFlight) return;
    activityInFlight = true;
    try {
      const data = await api("/api/activity?limit=50");
      renderActivity(data.activity || []);
      const status = document.querySelector("[data-activity-status]");
      if (status) status.textContent = `${(data.activity || []).length} aktivitas terakhir`;
    } catch (error) {
      // Kegagalan polling sesaat tidak boleh menghapus daftar yang sudah
      // tampil: pesan error hanya ditulis bila daftar masih kosong.
      const list = document.querySelector("[data-activity-list]");
      const status = document.querySelector("[data-activity-status]");
      if (list && !list.querySelector(".timeline-item")) {
        list.innerHTML = "";
        const item = document.createElement("li");
        item.className = "timeline-empty";
        item.textContent = `Gagal memuat aktivitas: ${error.message}`;
        list.appendChild(item);
        if (status) status.textContent = "Gagal memuat aktivitas";
      } else if (status) {
        status.textContent = "Pembaruan aktivitas tertunda…";
      }
    } finally {
      activityInFlight = false;
    }
  }

  document.querySelector("[data-refresh-runs]")?.addEventListener("click", async (event) => {
    event.preventDefault();
    const button = event.currentTarget;
    if (button.disabled) return;
    button.disabled = true;
    try {
      toast("Memuat ulang dari GitHub…", "info", 1600);
      await loadRepository(true);
    } finally {
      button.disabled = false;
    }
  });

  let syncing = false;

  document.querySelector("[data-sync-repo]")?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    // Kunci tombol sejak klik pertama (termasuk selama dialog konfirmasi)
    // agar tidak ada dua sinkronisasi berjalan bersamaan.
    if (syncing || button.disabled) return;
    syncing = true;
    const originalHTML = button.innerHTML;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    try {
      const confirmed = await confirmAction({
        title: "Sinkronkan file proyek?",
        message: "Panel akan mengunggah ulang workflow, script, wallpaper, dan file pendukung ke repository Anda. connection.json dan sesi aktif tidak diubah.",
        accept: "Ya, sinkronkan",
      });
      if (!confirmed) return;
      button.textContent = "Menyinkronkan…";
      // Sinkronisasi mengunggah banyak file ke GitHub dan bisa jauh lebih
      // lambat dari timeout API default 30 detik.
      const result = await api("/api/repository/sync", { method: "POST", timeoutMs: 120000 });
      // Toast sukses hanya dari respons aktual backend (result.ok/message
      // diteruskan server setelah upload selesai), bukan asumsi klien.
      if (result && result.ok === false) {
        toast(result.message || "Sinkronisasi gagal.", "error");
        return;
      }
      toast(result.message || "Repository disinkronkan.", "success");
      await loadRepository(true);
      await loadActivity();
    } catch (error) {
      toast(error.message, "error");
    } finally {
      syncing = false;
      button.disabled = false;
      button.removeAttribute("aria-busy");
      button.innerHTML = originalHTML;
    }
  });

  if (page) {
    loadRepository();
    loadActivity();
    window.setInterval(() => {
      if (!document.hidden) loadActivity();
    }, 10000);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) loadActivity();
    });
    // Halaman yang dipulihkan dari cache browser (Back/Forward) tidak
    // menjalankan ulang skrip; segarkan activity saat pageshow.
    window.addEventListener("pageshow", () => loadActivity());
  }
})();
