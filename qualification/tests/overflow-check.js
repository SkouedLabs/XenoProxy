// Layout overflow detection. Run in the page with Playwright: `page.evaluate(OVERFLOW_CHECK_SOURCE)`.
// Returns { pageOverflow, viewport, items }. A failure is pageOverflow (the page scrolls horizontally) or an
// item that is clipped or sticks out of its box with no horizontal scroll container to hold it.
(() => {
  const root = document.documentElement;
  const viewportWidth = root.clientWidth;
  const pageOverflow = root.scrollWidth > viewportWidth + 1;

  const describe = (el) => {
    const id = el.id ? `#${el.id}` : "";
    const cls = typeof el.className === "string" && el.className.trim()
      ? "." + el.className.trim().split(/\s+/).slice(0, 3).join(".")
      : "";
    return `${el.tagName.toLowerCase()}${id}${cls}`;
  };

  const scrollsX = (el) => {
    const overflowX = getComputedStyle(el).overflowX;
    return overflowX === "auto" || overflowX === "scroll";
  };

  const insideScrollContainer = (el) => {
    for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
      if (scrollsX(p)) return true;
    }
    return false;
  };

  const items = [];
  for (const el of document.body.querySelectorAll("*")) {
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || style.position === "fixed") continue;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) continue;
    // Not findings: screen-reader text, and the closed navigation drawer parked off screen.
    if (el.closest(".sr-only") || (el.closest("aside, nav") && rect.right <= 0)) continue;

    if (!insideScrollContainer(el) && (rect.right > viewportWidth + 1 || rect.left < -1)) {
      items.push({ kind: "outside-viewport", selector: describe(el), right: Math.round(rect.right), left: Math.round(rect.left) });
      continue;
    }
    const clipsX = style.overflowX === "hidden" || style.overflowX === "clip";
    // An ellipsis is a deliberate cut: the rule below checks that the full text stays reachable.
    if (clipsX && style.textOverflow !== "ellipsis" && el.scrollWidth > el.clientWidth + 1) {
      items.push({ kind: "clipped-content", selector: describe(el), scrollWidth: el.scrollWidth, clientWidth: el.clientWidth });
    }
    const truncates = style.textOverflow === "ellipsis" && el.scrollWidth > el.clientWidth + 1;
    if (truncates && !el.getAttribute("title") && !el.getAttribute("aria-label")) {
      items.push({ kind: "truncated-without-title", selector: describe(el), text: (el.textContent || "").trim().slice(0, 60) });
    }
  }
  return { pageOverflow, viewport: viewportWidth, items: items.slice(0, 50) };
})();
