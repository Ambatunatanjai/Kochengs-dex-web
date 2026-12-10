/* Settings form */
(function () {
  "use strict";

  const { api, toast, confirmAction, setText } = window.KDS;
  const form = document.querySelector("[data-config-form]");
  if (!form) return;

  const saveStatus = document.querySelector("[data-save-status]");
  const passwordInput = form.querySelector("[data-rdp-password]");
  const generateInput = form.querySelector('input[name="generate_password"]');
  const repoInput = form.querySelector('input[name="repo_name"]');
  const repoPreview = document.querySelector("[data-repo-preview]");

  function renderResult(target, title, result) {
    const node = document.querySelector(`[data-result="${target}"]`);
    if (!node) return;
    node.innerHTML = "";
    node.classList.remove("is-ok", "is-error");

    const heading = document.createElement("strong");
    heading.textContent = title;
    node.appendChild(heading);

    if (result && Array.isArray(result.checks)) {
      const list = document.createElement("ul");
      for (const check of result.checks) {
        const item = document.createElement("li");
        item.className = check.ok ? "is-ok" : result.valid ? "is-warn" : "is-error";
        item.textContent = check.message;
        list.appendChild(item);
      }
      node.appendChild(list);
    } else if (result && result.message) {
      const paragraph = document.createElement("div");
      paragraph.textContent = result.message;
      node.appendChild(paragraph);
    }

    const ok = result && (result.valid === undefined ? true : result.valid);
    node.classList.add(ok ? "is-ok" : "is-error");
  }

  async function testGithub(button) {
    button.disabled = true;
    try {
      const token = form.querySelector("[data-github-token]")?.value || "";
      const result = await api("/api/validate/github", {
        method: "POST",
        body: { github_token: token },
      });
      renderResult("github", result.valid ? "Koneksi GitHub valid" : "Perlu perbaikan", result);
      toast(result.message || "Validasi selesai.", result.valid ? "success" : "error");
    } catch (error) {
      renderResult("github", "Validasi gagal", { message: error.message, valid: false });
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  async function testTailscale(button) {
    button.disabled = true;
    try {
      const key = form.querySelector("[data-tailscale-key]")?.value || "";
      const result = await api("/api/validate/tailscale", {
        method: "POST",
        body: { tailscale_auth_key: key },
      });
      renderResult("tailscale", result.valid ? "Auth key valid" : "Auth key bermasalah", result);
      toast(
        result.message || "Validasi selesai.",
        result.valid ? (result.network_ok === false ? "info" : "success") : "error"
      );
    } catch (error) {
      renderResult("tailscale", "Validasi gagal", { message: error.message, valid: false });
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  form.querySelectorAll("[data-test]").forEach((button) => {
    button.addEventListener("click", () => {
      if (button.dataset.test === "github") testGithub(button);
      if (button.dataset.test === "tailscale") testTailscale(button);
    });
  });

  function syncGenerateState() {
    if (!passwordInput || !generateInput) return;
    passwordInput.disabled = generateInput.checked;
    if (generateInput.checked) passwordInput.value = "";
  }
  generateInput?.addEventListener("change", syncGenerateState);
  syncGenerateState();

  repoInput?.addEventListener("input", () => {
    if (repoPreview) {
      const login = repoPreview.textContent.split("/")[0] || "";
      repoPreview.textContent = `${login}/${repoInput.value || "kochengsdex-rdp"}`;
    }
  });

  function setSaveState(message, type) {
    if (!saveStatus) return;
    saveStatus.textContent = message;
    saveStatus.classList.remove("is-ok", "is-error");
    if (type) saveStatus.classList.add(`is-${type}`);
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = form.querySelector('button[type="submit"]');
    const data = Object.fromEntries(new FormData(form).entries());
    data.generate_password = generateInput?.checked ? "1" : "";
    if (passwordInput?.disabled) data.rdp_password = "";

    if (submit) submit.disabled = true;
    setSaveState("Menyimpan konfigurasi…");
    try {
      const result = await api("/api/config", { method: "POST", body: data });
      setSaveState("Konfigurasi tersimpan.", "ok");
      toast(result.message || "Konfigurasi tersimpan.", "success");
      window.setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      setSaveState(error.message, "error");
      toast(error.message, "error");
    } finally {
      if (submit) submit.disabled = false;
    }
  });

  document.querySelector("[data-revoke-sessions]")?.addEventListener("click", async () => {
    const confirmed = await confirmAction({
      title: "Hentikan sesi login lain?",
      message: "Semua sesi login lain akan di-logout. Sesi di browser ini tetap aktif.",
      accept: "Ya, hentikan",
      danger: true,
    });
    if (!confirmed) return;
    try {
      const result = await api("/api/auth/revoke-sessions", { method: "POST" });
      toast(result.message || "Sesi lain dihentikan.", "success");
      window.setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      toast(error.message, "error");
    }
  });

  document.querySelector("[data-delete-config]")?.addEventListener("click", async () => {
    const deleteRepo = document.querySelector("[data-delete-repo]")?.checked;
    const confirmed = await confirmAction({
      title: "Hapus konfigurasi?",
      message: deleteRepo
        ? "Konfigurasi, password RDP, Tailscale key, PAT, DAN repository GitHub akan dihapus permanen. Tindakan ini tidak dapat dibatalkan."
        : "Konfigurasi, password RDP, Tailscale key, dan personal access token akan dihapus. Repository GitHub tetap ada.",
      accept: deleteRepo ? "Hapus semuanya" : "Hapus konfigurasi",
      danger: true,
    });
    if (!confirmed) return;
    try {
      const result = await api("/api/config/delete", {
        method: "POST",
        body: { delete_repository: deleteRepo ? "1" : "" },
      });
      toast(result.message || "Konfigurasi dihapus.", "success");
      window.setTimeout(() => window.location.assign("/dashboard"), 700);
    } catch (error) {
      toast(error.message, "error");
    }
  });

  if (window.location.hash === "#tailscale") {
    form.querySelector("[data-tailscale-key]")?.focus();
  }
  setText("[data-save-status]", saveStatus?.textContent || "");
})();
