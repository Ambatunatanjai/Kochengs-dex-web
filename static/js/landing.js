/* Landing: fade-in halus saat elemen masuk viewport (tanpa library).
   Animasi hanya dikunci bila pengguna mengizinkan motion; pada
   prefers-reduced-motion elemen langsung terlihat tanpa kelas armed. */
(function () {
  "use strict";

  var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var targets = document.querySelectorAll("[data-reveal]");
  if (reduceMotion || !("IntersectionObserver" in window) || !targets.length) {
    return;
  }
  document.documentElement.classList.add("reveal-armed");
  var observer = new IntersectionObserver(
    function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12, rootMargin: "0px 0px -40px 0px" }
  );
  targets.forEach(function (node) {
    observer.observe(node);
  });
})();
