/* Runs in <head> before the page paints. It marks the document as script-capable so the
 * boot screen only appears when the script that dismisses it will actually run.
 */
document.documentElement.classList.add("js");
document.documentElement.classList.add("booting");
