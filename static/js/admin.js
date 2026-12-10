/* Admin pages: konfirmasi form destruktif via dialog bersama (KDS). */
(function () {
  "use strict";
  if (!window.KDS) return;
  const { confirmAction } = window.KDS;
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const confirmed = await confirmAction({
        title: "Konfirmasi tindakan admin",
        message: form.dataset.confirm,
        accept: "Ya, lanjutkan",
        danger: true,
      });
      if (confirmed) form.submit();
    });
  });
})();
