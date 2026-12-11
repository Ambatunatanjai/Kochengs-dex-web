/* Activity Log: polling * /api/activity * dengan filter yang sama seperti URL. */
(function () {
  "use strict";
  if (!window.KDS) return;
  const { api, formatDateTime } = window.KDS;
  const list = document.querySelector("[data-activity-list]");
  if (!list) return;

  const params = new URLSearchParams(window.location.search);
  const query = new URLSearchParams({ limit: "100" });
  ["level", "source", "q"].forEach((key) => {
    const value = params.get(key);
    if (value) query.set(key, value);
  });

  let signature = "";
  let timer = null;

  function render(items) {
    const sig = items.map((i) => `${i.id}:${i.message}`).join("|");
    if (sig === signature && list.children.length) return;
    signature = sig;
    list.innerHTML = "";
    if (!items.length) {
      const li = document.createElement("li");
      li.className = "timeline-empty";
      li.textContent = "Belum ada aktivitas yang cocok dengan filter.";
      list.appendChild(li);
      return;
    }
    const fragment = document.createDocumentFragment();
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
      meta.textContent = `${formatDateTime(item.created_at)} · ${item.source || "system"} · ${item.level || "info"}`;
      body.append(text, meta);
      li.append(dot, body);
      fragment.appendChild(li);
    }
    list.appendChild(fragment);
    const updated = document.querySelector("[data-activity-updated]");
    if (updated) {
      updated.textContent = `Diperbarui ${new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "Asia/Jakarta" })} WIB`;
    }
  }

  async function load() {
    try {
      const data = await api(`/api/activity?${query.toString()}`);
      render(data.activity || []);
    } catch {
      /* kegagalan polling tidak menghapus daftar hasil render server */
    } finally {
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (!document.hidden) load();
        else schedule();
      }, 15000);
    }
  }

  function schedule() {
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(load, 15000);
  }

  document.querySelector("[data-activity-refresh]")?.addEventListener("click", () => {
    signature = "";
    load();
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) load();
  });

  load();
})();
