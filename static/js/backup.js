/* Halaman Backup: buat/pulihkan/hapus arsip via API dengan konfirmasi. */
(function () {
  "use strict";
  if (!window.KDS) return;
  const { api, toast, confirmAction, csrfToken } = window.KDS;

  function formatMB(bytes) {
    return `${((Number(bytes) || 0) / (1024 * 1024)).toFixed(2)} MB`;
  }

  function busy(button, label) {
    const original = button?.innerHTML || "";
    if (button) {
      button.dataset.original = original;
      button.disabled = true;
      if (label) button.textContent = label;
      button.setAttribute("aria-busy", "true");
    }
    return () => {
      if (button) {
        button.disabled = false;
        button.innerHTML = button.dataset.original || original;
        button.removeAttribute("aria-busy");
      }
    };
  }

  async function refreshList() {
    const data = await api("/api/backups");
    renderList(data);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function renderList(data) {
    const table = document.querySelector("[data-backup-table]");
    const total = document.querySelector("[data-backups-total]");
    const backups = data.backups || [];
    if (total) {
      total.textContent = `${data.total_backups ?? backups.length} backup · ${formatMB(data.total_bytes || 0)}`;
    }
    if (!table) {
      if (!backups.length) window.location.reload();
      return;
    }
    const tbody = table.querySelector("tbody");
    if (!tbody) return;
    tbody.innerHTML = "";
    const active = Boolean(data.session_active);
    for (const backup of backups) {
      const tr = el("tr");
      tr.dataset.backupRow = "";
      tr.dataset.name = backup.name;
      const nameCell = el("td", "mono", backup.name);
      const sizeCell = el("td", null, formatMB(backup.size_bytes));
      sizeCell.dataset.backupSizeBytes = String(backup.size_bytes || 0);
      const dateCell = el("td", null, backup.created_at ? backup.created_at : "—");
      if (backup.created_at) {
        const parsed = new Date(backup.created_at);
        if (!Number.isNaN(parsed.getTime())) {
          dateCell.textContent =
            new Intl.DateTimeFormat("id-ID", {
              day: "2-digit",
              month: "short",
              year: "numeric",
              hour: "2-digit",
              minute: "2-digit",
              timeZone: "Asia/Jakarta",
            }).format(parsed) + " WIB";
        }
      }
      const actions = el("td");
      const wrap = el("div", "backup-row-actions");
      const restoreForm = document.createElement("form");
      restoreForm.method = "post";
      restoreForm.dataset.backupRestoreForm = "";
      const restoreBtn = el("button", "btn btn-ghost", "Pulihkan");
      restoreBtn.type = "submit";
      restoreBtn.dataset.backupRestore = "";
      restoreBtn.dataset.name = backup.name;
      restoreBtn.disabled = active;
      const csrf1 = document.createElement("input");
      csrf1.type = "hidden";
      csrf1.name = "csrf_token";
      csrf1.value = csrfToken;
      const name1 = document.createElement("input");
      name1.type = "hidden";
      name1.name = "name";
      name1.value = backup.name;
      restoreForm.append(csrf1, name1, restoreBtn);

      const deleteForm = document.createElement("form");
      deleteForm.method = "post";
      deleteForm.dataset.backupDeleteForm = "";
      const deleteBtn = el("button", "btn btn-danger", "Hapus");
      deleteBtn.type = "submit";
      deleteBtn.dataset.backupDelete = "";
      deleteBtn.dataset.name = backup.name;
      deleteBtn.disabled = active;
      const csrf2 = document.createElement("input");
      csrf2.type = "hidden";
      csrf2.name = "csrf_token";
      csrf2.value = csrfToken;
      const name2 = document.createElement("input");
      name2.type = "hidden";
      name2.name = "name";
      name2.value = backup.name;
      deleteForm.append(csrf2, name2, deleteBtn);

      wrap.append(restoreForm, deleteForm);
      actions.appendChild(wrap);
      tr.append(nameCell, sizeCell, dateCell, actions);
      tbody.appendChild(tr);
    }
    if (!backups.length) window.location.reload();
  }

  async function handleCreate(event) {
    event.preventDefault();
    const button = event.target.querySelector("button[type='submit']");
    const done = busy(button, "Membuat backup…");
    try {
      const data = await api("/api/backups/create", { method: "POST", body: {}, timeoutMs: 120000 });
      toast(data.message || "Backup berhasil dibuat.", "success");
      await refreshList();
    } catch (error) {
      toast(error.message || "Pembuatan backup gagal.", "error");
    } finally {
      done();
    }
  }

  async function handleRestore(event, name) {
    event.preventDefault();
    const confirmed = await confirmAction({
      title: "Pulihkan backup?",
      message: `Isi arsip ${name} akan menimpa file sejenis di persistent-data/ pada repository Anda. File lain di folder itu dibiarkan. Lanjutkan?`,
      accept: "Ya, pulihkan",
      danger: false,
    });
    if (!confirmed) return;
    const button = event.target.querySelector("button[type='submit']");
    const done = busy(button, "Memulihkan…");
    try {
      const data = await api("/api/backups/restore", { method: "POST", body: { name }, timeoutMs: 120000 });
      toast(data.message || "Backup berhasil dipulihkan.", "success");
      await refreshList();
    } catch (error) {
      toast(error.message || "Pemulihan backup gagal.", "error");
    } finally {
      done();
    }
  }

  async function handleDelete(event, name) {
    event.preventDefault();
    const confirmed = await confirmAction({
      title: "Hapus backup permanen?",
      message: `Arsip ${name} akan dihapus permanen dari repository Anda dan tidak dapat dikembalikan.`,
      accept: "Ya, hapus permanen",
      danger: true,
    });
    if (!confirmed) return;
    const button = event.target.querySelector("button[type='submit']");
    const done = busy(button, "Menghapus…");
    try {
      const data = await api("/api/backups/delete", { method: "POST", body: { name } });
      toast(data.message || "Backup berhasil dihapus.", "success");
      await refreshList();
    } catch (error) {
      toast(error.message || "Penghapusan backup gagal.", "error");
    } finally {
      done();
    }
  }

  function syncCustomWrap(form) {
    const select = form.querySelector("[data-backup-auto-interval]");
    const wrap = form.querySelector("[data-backup-custom-wrap]");
    const input = form.querySelector("[data-backup-custom-minutes]");
    const custom = select?.value === "custom";
    if (wrap) wrap.hidden = !custom;
    if (input) input.disabled = !custom;
    return custom;
  }

  async function handlePrefs(event) {
    event.preventDefault();
    const form = event.target;
    const button = form.querySelector("[data-backup-prefs-save]");
    const done = busy(button, "Menyimpan…");
    const custom = syncCustomWrap(form);
    try {
      const data = await api("/api/backups/preferences", {
        method: "POST",
        body: {
          enabled: Boolean(form.querySelector("[data-backup-auto-toggle]")?.checked),
          auto_restore_enabled: Boolean(form.querySelector("[data-backup-auto-restore-toggle]")?.checked),
          interval_minutes: custom
            ? "custom"
            : Number(form.querySelector("[data-backup-auto-interval]")?.value),
          // Hanya kirim custom saat mode custom dipilih; preset tidak
          // boleh tertimpa sisa nilai custom lama.
          custom_minutes: custom ? form.querySelector("[data-backup-custom-minutes]")?.value || "" : "",
        },
      });
      const active = form.querySelector("[data-backup-active-interval]");
      if (active && data.preferences?.interval_label) active.textContent = data.preferences.interval_label;
      const status = form.querySelector("[data-backup-prefs-status]");
      if (status) status.textContent = data.message || "Pengaturan backup otomatis disimpan.";
      toast(data.message || "Pengaturan backup otomatis disimpan.", "success");
    } catch (error) {
      toast(error.message || "Pengaturan backup otomatis gagal disimpan.", "error");
    } finally {
      done();
    }
  }

  document.querySelectorAll("[data-backup-prefs-form]").forEach((form) => {
    syncCustomWrap(form);
    form.querySelector("[data-backup-auto-interval]")?.addEventListener("change", () => syncCustomWrap(form));
  });

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (form.hasAttribute("data-backup-prefs-form")) {
      handlePrefs(event);
    } else if (form.hasAttribute("data-backup-create-form")) {
      handleCreate(event);
    } else if (form.hasAttribute("data-backup-restore-form")) {
      const name = form.querySelector("[name='name']")?.value || "";
      handleRestore(event, name);
    } else if (form.hasAttribute("data-backup-delete-form")) {
      const name = form.querySelector("[name='name']")?.value || "";
      handleDelete(event, name);
    }
  });
})();
