/* Runs in <head> before the page paints. The boot screen plays once per tab session:
 * if this tab has already booted, the overlay is never shown (and never flashes).
 */
try {
  if (!sessionStorage.getItem("cd-booted")) {
    document.documentElement.classList.add("boot-pending", "booting");
  }
} catch (err) {
  // storage blocked: skip the boot screen rather than risk it never closing
}
