/* Kochengsdex Web Control Panel - utilitas bersama */
(function () {
  "use strict";

  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";

  class ApiError extends Error {
    constructor(message, status, payload) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.payload = payload || null;
    }
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    const init = { method, credentials: "same-origin", headers, cache: "no-store" };

    if (options.body !== undefined && options.body !== null) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    if (method !== "GET" && method !== "HEAD") {
      headers["X-CSRF-Token"] = csrfToken;
    }

    // Batas waktu agar klik tidak pernah menggantung tanpa respons:
    // server yang lambat/terkait GitHub API selalu menghasilkan pesan.
    const timeoutMs = options.timeoutMs ?? 30000;
    let controller = null;
    let timer = null;
    if (options.signal) {
      init.signal = options.signal;
    } else if (typeof AbortController !== "undefined") {
      controller = new AbortController();
      init.signal = controller.signal;
      timer = window.setTimeout(() => controller.abort(), timeoutMs);
    }

    let response;
    try {
      response = await fetch(path, init);
    } catch (error) {
      if (error && error.name === "AbortError") {
        if (controller && controller.signal.aborted) {
          throw new ApiError(
            "Permintaan melebihi batas waktu. Server mungkin sedang sibuk atau GitHub API lambat — coba lagi beberapa saat lagi.",
            408
          );
        }
        throw error;
      }
      throw new ApiError("Tidak dapat terhubung ke server.", 0);
    } finally {
      if (timer) window.clearTimeout(timer);
    }

    let payload = null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch (error) {
        payload = null;
      }
    }

    if (!response.ok) {
      if (response.status === 401) {
        const target = new URL("/login", window.location.origin);
        window.location.assign(target.toString());
        throw new ApiError("Sesi login berakhir.", 401, payload);
      }
      const message = (payload && payload.error) || `Permintaan gagal (HTTP ${response.status}).`;
      throw new ApiError(message, response.status, payload);
    }
    return payload;
  }

  function toast(message, type = "info", timeout = 5200) {
    const stack = document.querySelector("[data-toast-stack]");
    if (!stack) return;
    // Dedupe: pesan yang sama tidak ditumpuk berkali-kali.
    const existing = [...stack.children].find((child) => child.textContent === String(message) && child.className.includes(`toast-${type}`));
    if (existing) existing.remove();
    while (stack.children.length >= 4) stack.firstChild.remove();
    const node = document.createElement("div");
    node.className = `toast toast-${type}`;
    node.setAttribute("role", "status");
    node.textContent = message;
    stack.appendChild(node);
    window.setTimeout(() => {
      node.style.opacity = "0";
      window.setTimeout(() => node.remove(), 240);
    }, timeout);
  }

  async function copyText(text, label = "Disalin ke clipboard.") {
    const value = text == null ? "" : String(text);
    if (!value || value === "—") {
      toast("Tidak ada data untuk disalin.", "error");
      return false;
    }
    // 1) Clipboard API modern (konteks aman). Keberhasilan hanya diakui
    //    bila promise benar-benar resolve.
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        toast(label, "success", 2600);
        return true;
      } catch (error) {
        // Lanjut ke fallback di bawah; jangan langsung menyatakan sukses.
      }
    }
    // 2) Fallback textarea + execCommand (HTTP/non-secure context & browser
    //    lama). execCommand mengembalikan boolean: hanya true yang berarti
    //    teks benar-benar masuk clipboard. Versi lama mengabaikan nilai ini
    //    sehingga menampilkan toast sukses palsu.
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.setAttribute("aria-hidden", "true");
    // font-size >=16px mencegah zoom otomatis iOS saat textarea difokuskan.
    area.style.cssText =
      "position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;font-size:16px;border:0;padding:0;";
    document.body.appendChild(area);
    let copied = false;
    try {
      area.focus({ preventScroll: true });
      area.select();
      area.setSelectionRange(0, value.length);
      copied = typeof document.execCommand === "function" && document.execCommand("copy");
    } catch (error) {
      copied = false;
    } finally {
      area.remove();
    }
    if (copied) {
      toast(label, "success", 2600);
      return true;
    }
    toast("Gagal menyalin. Salin secara manual dari teks yang ditampilkan.", "error");
    return false;
  }

  function confirmAction({ title = "Konfirmasi", message = "Lanjutkan tindakan ini?", accept = "Ya, lanjutkan", danger = false } = {}) {
    const dialog = document.querySelector("[data-confirm-dialog]");
    if (!dialog || typeof dialog.showModal !== "function") {
      return Promise.resolve(window.confirm(message));
    }
    const titleNode = dialog.querySelector("[data-confirm-title]");
    const messageNode = dialog.querySelector("[data-confirm-message]");
    const acceptButton = dialog.querySelector("[data-confirm-accept]");
    if (titleNode) titleNode.textContent = title;
    if (messageNode) messageNode.textContent = message;
    if (acceptButton) {
      acceptButton.textContent = accept;
      acceptButton.classList.toggle("btn-danger", danger);
      acceptButton.classList.toggle("btn-primary", !danger);
    }
    dialog.returnValue = "";
    return new Promise((resolve) => {
      const handleClose = () => {
        dialog.removeEventListener("close", handleClose);
        resolve(dialog.returnValue === "confirm");
      };
      dialog.addEventListener("close", handleClose);
      try {
        dialog.showModal();
      } catch (error) {
        // Dialog tidak dapat dibuka (sudah terbuka, browser lama, dsb.):
        // jangan biarkan pemanggil menggantung tanpa respons.
        dialog.removeEventListener("close", handleClose);
        resolve(window.confirm(message));
      }
    });
  }

  function parseDate(value) {
    if (!value) return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  // Seluruh tampilan waktu memakai WIB (Asia/Jakarta) secara eksplisit,
  // tidak bergantung timezone perangkat pengguna. Timestamp sumber tetap
  // UTC absolut sehingga tidak ada offset ganda.
  const DISPLAY_TIME_ZONE = "Asia/Jakarta";

  function formatDateTime(value) {
    const date = parseDate(value);
    if (!date) return "—";
    return (
      new Intl.DateTimeFormat("id-ID", {
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        timeZone: DISPLAY_TIME_ZONE,
      }).format(date) + " WIB"
    );
  }

  function formatDuration(totalSeconds) {
    const seconds = Math.max(0, Number(totalSeconds) || 0);
    if (seconds <= 0) return "0 menit";
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    if (hours > 0) return `${hours} jam ${minutes} menit`;
    if (minutes > 0) return `${minutes} menit`;
    return `${Math.floor(seconds)} detik`;
  }

  function statusTone(session) {
    if (!session) return "idle";
    if (session.active) return "active";
    if (session.error || ["failure", "startup_failure"].includes(session.conclusion)) return "error";
    if (session.status === "expired") return "warn";
    if (session.status === "completed") {
      return session.conclusion === "cancelled" ? "idle" : "ok";
    }
    if (session.status === "provisioning" || session.status === "queued") return "warn";
    return "idle";
  }

  function setText(selector, value, root = document) {
    const node = root.querySelector(selector);
    if (node) node.textContent = value == null || value === "" ? "—" : value;
  }

  function show(node, visible) {
    if (!node) return;
    node.hidden = !visible;
  }

  const PAUSE_ICON =
    '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true"><rect x="7" y="5" width="3.5" height="14" rx="1"/><rect x="13.5" y="5" width="3.5" height="14" rx="1"/></svg>';
  const PLAY_ICON =
    '<svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true"><path d="M8 5v14l11-7z"/></svg>';

  // Tombol pause pada log HANYA membekukan tampilan (render) log di sisi
  // klien. Ia tidak pernah mengirim perintah ke workflow backend, jadi
  // proses yang berjalan tidak ikut berhenti/terbatal.
  function setLogPaused(button, paused) {
    if (!button) return;
    button.dataset.active = paused ? "true" : "false";
    button.setAttribute("aria-pressed", String(paused));
    const label = paused ? "Lanjutkan tampilan log" : "Jeda tampilan log";
    button.title = label;
    button.setAttribute("aria-label", label);
    button.innerHTML = paused ? PLAY_ICON : PAUSE_ICON;
  }

  // Avatar yang gagal dimuat (URL kosong/rusak/diblokir jaringan) tidak
  // boleh tampil sebagai broken-image: ganti dengan fallback inisial
  // bertema yang sama, tanpa memengaruhi elemen lain.
  function replaceBrokenAvatar(img) {
    if (img.dataset.fallbackApplied) return;
    img.dataset.fallbackApplied = "1";
    const span = document.createElement("span");
    span.className = "avatar avatar-fallback";
    span.setAttribute("aria-hidden", "true");
    span.textContent = (img.dataset.initial || "?").slice(0, 1).toUpperCase();
    img.replaceWith(span);
  }

  function initAvatarFallbacks() {
    document.querySelectorAll("img.avatar").forEach((img) => {
      if (img.complete && img.naturalWidth === 0 && img.getAttribute("src")) {
        replaceBrokenAvatar(img);
      } else {
        img.addEventListener("error", () => replaceBrokenAvatar(img), { once: true });
      }
    });
  }

  function initShell() {
    const navToggle = document.querySelector("[data-nav-toggle]");
    const nav = document.querySelector("[data-nav]");
    const backdrop = document.querySelector("[data-nav-backdrop]");

    const closeNav = () => {
      if (!nav) return;
      nav.classList.remove("is-open");
      navToggle?.setAttribute("aria-expanded", "false");
      navToggle?.setAttribute("aria-label", "Buka navigasi");
      document.body.classList.remove("nav-is-open");
      if (backdrop) backdrop.hidden = true;
    };
    if (navToggle && nav) {
      navToggle.addEventListener("click", () => {
        const open = nav.classList.toggle("is-open");
        navToggle.setAttribute("aria-expanded", String(open));
        navToggle.setAttribute("aria-label", open ? "Tutup navigasi" : "Buka navigasi");
        document.body.classList.toggle("nav-is-open", open);
        if (backdrop) backdrop.hidden = !open;
      });
      nav.querySelectorAll("a").forEach((link) => link.addEventListener("click", closeNav));
      backdrop?.addEventListener("click", closeNav);
      window.addEventListener("resize", () => {
        if (window.innerWidth > 1024) closeNav();
      });
    }

    const userToggle = document.querySelector("[data-user-toggle]");
    const dropdown = document.querySelector("[data-user-dropdown]");
    if (userToggle && dropdown) {
      const close = () => {
        dropdown.hidden = true;
        userToggle.setAttribute("aria-expanded", "false");
      };
      userToggle.addEventListener("click", (event) => {
        event.stopPropagation();
        const next = dropdown.hidden;
        dropdown.hidden = !next;
        userToggle.setAttribute("aria-expanded", String(next));
      });
      document.addEventListener("click", (event) => {
        if (!dropdown.hidden && !dropdown.contains(event.target) && !userToggle.contains(event.target)) close();
      });
      document.addEventListener("keydown", (event) => {
        if (event.key === "Escape") {
          close();
          closeNav();
        }
      });
    } else {
      document.addEventListener("keydown", (event) => {
        if (event.key === "Escape") closeNav();
      });
    }

    document.querySelectorAll("[data-logout-form]").forEach((logoutForm) => {
      logoutForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const confirmed = await confirmAction({
          title: "Logout dari Kochengsdex?",
          message: "Anda akan keluar dari sesi ini. Konfigurasi, akun, dan sesi RDP Anda tidak terhapus dan tetap tersedia setelah login kembali.",
          accept: "Ya, logout",
          danger: true,
        });
        if (confirmed) logoutForm.submit();
      });
    });
  }

  function initPasswordToggles() {
    document.querySelectorAll("[data-toggle-password]").forEach((button) => {
      const input = document.getElementById(button.dataset.togglePassword);
      if (!input) return;
      button.addEventListener("click", () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        button.setAttribute("aria-pressed", String(show));
        const label = show ? "Sembunyikan token" : "Tampilkan token";
        button.setAttribute("aria-label", label);
        button.title = label;
      });
    });
  }

  function initOAuthButtons() {
    // Loading state untuk tombol OAuth: klik pertama menandai tombol
    // sibuk (klik ganda diabaikan) lalu navigasi ke endpoint OAuth
    // berjalan seperti biasa.
    document.querySelectorAll("[data-oauth-start]").forEach((button) => {
      button.addEventListener("click", () => {
        if (button.classList.contains("is-loading")) return;
        button.classList.add("is-loading");
        button.setAttribute("aria-busy", "true");
        const label = button.querySelector(".btn-label");
        if (label && !label.dataset.original) {
          label.dataset.original = label.textContent;
          label.textContent = "Menghubungkan ke Google…";
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initShell();
    initPasswordToggles();
    initOAuthButtons();
    initAvatarFallbacks();
  });
  // Gambar yang sudah gagal sebelum DOMContentLoaded (cache error)
  // tetap ditangani saat dokumen selesai dimuat.
  window.addEventListener("load", initAvatarFallbacks);

  window.KDS = {
    api,
    ApiError,
    csrfToken,
    DISPLAY_TIME_ZONE,
    toast,
    copyText,
    setLogPaused,
    confirmAction,
    formatDateTime,
    formatDuration,
    formatRelative: (value) => formatDateTime(value),
    statusTone,
    setText,
    show,
    parseDate,
  };
})();
