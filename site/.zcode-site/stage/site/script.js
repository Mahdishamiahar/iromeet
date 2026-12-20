// IroMeet landing — smooth interactions
document.addEventListener('DOMContentLoaded', () => {
  // FAQ: close other items when one opens
  const items = document.querySelectorAll('.faq details');
  items.forEach((d) => {
    d.addEventListener('toggle', () => {
      if (d.open) items.forEach((o) => { if (o !== d) o.open = false; });
    });
  });

  // Reveal-on-scroll
  const io = new IntersectionObserver(
    (entries) => entries.forEach((e) => {
      if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
    }),
    { threshold: 0.12 }
  );
  document.querySelectorAll('.card, .plat, .step, .stat').forEach((el) => io.observe(el));
});
