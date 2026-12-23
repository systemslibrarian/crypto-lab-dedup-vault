/** The page's exhibits in reading order, by the short names the strip and the
 * Further reading notes both use. `id` is the exhibit section's element id. */
export const EXHIBITS = [
  { id: "exhibit-1", title: "Equal-file comparison" },
  { id: "exhibit-2", title: "Dictionary pressure" },
  { id: "exhibit-3", title: "Who learns what?" },
  { id: "exhibit-4", title: "Possession and lifecycle boundaries" },
  { id: "exhibit-5", title: "Construction and limits" },
  { id: "challenge", title: "Challenge" },
] as const;

export function exhibitStripMarkup(): string {
  const items = EXHIBITS.map(
    ({ id, title }, index) =>
      `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(index + 1).padStart(2, "0")}</span> ${title}</a></li>`,
  ).join("");
  return `<nav class="exhibit-strip" aria-label="Exhibits"><ol role="list">${items}</ol></nav>`;
}

/** Underline the exhibit being read: the last one whose top has passed just
 * under the sticky top bar, where a strip link lands it (scroll-margin-top is
 * 5rem). */
export function trackExhibitStrip(): void {
  const links = Array.from(
    document.querySelectorAll<HTMLAnchorElement>(".exhibit-strip-item"),
  );
  const targets = links.map((link) =>
    document.getElementById(link.hash.slice(1)),
  );
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index;
    });
    links.forEach((link, index) => {
      if (index === current) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    });
  };
  window.addEventListener(
    "scroll",
    () => {
      if (!frame) frame = requestAnimationFrame(update);
    },
    { passive: true },
  );
  update();
}
