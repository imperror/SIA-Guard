/* SIA-GUARD shared helpers */

// Replace {{ORIGIN}} placeholders in code snippets with the real gateway origin,
// so every snippet on /connect is copy-paste correct for this deployment.
document.querySelectorAll("[data-origin]").forEach((el) => {
  el.innerHTML = el.innerHTML.replaceAll("__ORIGIN__", window.location.origin);
});

// Copy buttons for code blocks.
document.querySelectorAll(".codeblock").forEach((block) => {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "copy-btn";
  btn.textContent = "Copy";
  btn.addEventListener("click", async () => {
    const pre = block.querySelector("pre");
    try {
      await navigator.clipboard.writeText(pre ? pre.innerText : block.innerText);
      btn.textContent = "Copied!";
    } catch (_) {
      btn.textContent = "Select manually";
    }
    setTimeout(() => { btn.textContent = "Copy"; }, 1600);
  });
  block.appendChild(btn);
});

// Generic client-side filter: chips with [data-filter] toggle items with [data-tags].
document.querySelectorAll("[data-filter]").forEach((chip) => {
  chip.addEventListener("click", () => {
    const group = chip.closest(".filter-row");
    group.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    const want = chip.dataset.filter;
    document.querySelectorAll("[data-tags]").forEach((item) => {
      const tags = (item.dataset.tags || "").split(" ");
      item.style.display = want === "all" || tags.includes(want) ? "" : "none";
    });
  });
});
