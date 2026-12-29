// Shared by the dashboard, the trace viewer and the test report. Everything that is shown is untrusted, so
// it only ever becomes text.
const DejaInspector = (() => {
  const el = (tag, className, ...children) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.append(...children.filter((child) => child !== null && child !== undefined && child !== "")
      .map((child) => child instanceof Node ? child : String(child)));
    return element;
  };
  const duration = (ms) => ms === null || ms === undefined ? "–"
    : ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(ms < 10000 ? 2 : 1)} s`
    : `${Math.floor(ms / 60000)} min ${Math.floor(ms % 60000 / 1000)} s`;

  const copyButton = (label, text) => {
    const element = el("button", "", label);
    element.type = "button";
    element.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        element.textContent = "Copied";
      } catch {
        // Browsers allow the clipboard only on HTTPS and localhost.
        const area = el("textarea");
        area.value = text;
        document.body.append(area);
        area.select();
        element.textContent = document.execCommand("copy") ? "Copied" : "Could not copy";
        area.remove();
      }
      setTimeout(() => { element.textContent = label; }, 1500);
    });
    return element;
  };

  // Elements of a screen
  /** The index of the smallest element at a place, given as shares of the width and height, or -1. */
  const nodeAt = (tree, left, top) => {
    if (!tree) return -1;
    const [x, y] = [left * tree.viewportWidth, top * tree.viewportHeight];
    let found = -1;
    let smallest = Infinity;
    tree.nodes.forEach(({ frame }, at) => {
      if (!frame || frame.width <= 0 || frame.height <= 0) return;
      if (x < frame.x || y < frame.y || x > frame.x + frame.width || y > frame.y + frame.height) return;
      const area = frame.width * frame.height;
      // Of equal ones the last, which is the innermost.
      if (area <= smallest) [found, smallest] = [at, area];
    });
    return found;
  };
  /** Like `nodeAt`, for a click on the element that shows the screen. */
  const nodeAtClick = (tree, event, screen) => {
    const area = screen.getBoundingClientRect();
    if (!area.width || !area.height) return -1;
    return nodeAt(tree, (event.clientX - area.left) / area.width, (event.clientY - area.top) / area.height);
  };
  const place = (element, frame, tree) => {
    element.style.left = `${frame.x / tree.viewportWidth * 100}%`;
    element.style.top = `${frame.y / tree.viewportHeight * 100}%`;
    element.style.width = `${frame.width / tree.viewportWidth * 100}%`;
    element.style.height = `${frame.height / tree.viewportHeight * 100}%`;
    return element;
  };
  /** Steps for a flow, as `[title, yaml]`. `snippet.selector` and `snippet.input` are YAML already. */
  const snippetSteps = (snippet) => {
    const step = (command) => `- ${command}:\n    ${snippet.key}: ${snippet.selector}\n`;
    const steps = [["tapOn", step("tapOn")], ["assertVisible", step("assertVisible")]];
    if (snippet.input) steps.push(["inputText", `${step("tapOn")}- inputText: ${snippet.input}\n`]);
    return steps;
  };
  const matchText = (snippet, tree) => {
    const isId = snippet.key === "id";
    if (snippet.matches > 1) return `matches ${snippet.matches} nodes — add ${isId ? "index" : "index/id"}`;
    // A flow also looks at titles and placeholders, which a trace only has in place of a missing label.
    const unique = isId ? "unique id" : "only match among the recorded labels and values";
    return tree.truncated ? `${unique} in the recorded part` : unique;
  };
  /** What to paste into a flow for the element at `at`. */
  const snippetBox = (tree, at, snippets) => {
    const node = tree?.nodes[at];
    if (!node) return el("p", "dj-note", "Click an element on the screen or in the tree to get its YAML.");
    const title = el("strong", "", node.type || "Element");
    const snippet = snippets?.find((candidate) => candidate.node === at);
    if (!snippet) {
      return el("div", "dj-snippets", title, el("p", "dj-note", "This element has no id or text that a flow can use. Try the element around it."));
    }
    const badge = el("span", `dj-badge ${snippet.matches > 1 ? "dj-many" : "dj-unique"}`, matchText(snippet, tree));
    return el("div", "dj-snippets", title, " ", badge, ...snippetSteps(snippet).map(([name, yaml]) => {
      const copy = copyButton("Copy", yaml);
      copy.setAttribute("aria-label", `Copy ${name}`);
      return el("div", "dj-snippet", el("pre", "", yaml), copy);
    }));
  };

  // Time
  const end = (item) => item.startedAtMs + item.durationMs;
  const overlaps = (request, step) => Boolean(step) && request.startedAtMs <= end(step) && end(request) >= step.startedAtMs;
  const lane = (item, total, className) => {
    const bar = el("span", className);
    bar.style.left = `${item.startedAtMs / total * 100}%`;
    bar.style.width = `${item.durationMs / total * 100}%`;
    return bar;
  };
  /** One bar per step, all on the same time axis. */
  const waterfall = (steps, current, onSelect) => {
    if (!steps.length) return el("p", "dj-note", "No steps.");
    const total = Math.max(1, ...steps.map(end));
    const rows = steps.map((step) => {
      const row = el(onSelect ? "button" : "div", "dj-row",
        el("span", "dj-name", `${step.index}. ${step.command}`),
        el("span", "dj-track", lane(step, total, `dj-bar dj-${step.status}`)),
        el("span", "dj-time", duration(step.durationMs)));
      row.title = `${step.command}: ${step.status}, from ${duration(step.startedAtMs)}`;
      if (onSelect) {
        row.type = "button";
        row.addEventListener("click", () => onSelect(step));
      }
      if (step === current) row.setAttribute("aria-current", "step");
      return row;
    });
    return el("div", "dj-rows", ...rows);
  };
  /** The requests of the run. Those during `step` are marked. */
  const networkPanel = (network, step, steps) => {
    if (!network?.events.length) {
      return el("p", "dj-note", "No requests. They are recorded for runs with --trace and a network option such as --record-net or --replay-net.");
    }
    const { events } = network;
    const total = Math.max(1, ...events.map(end), ...steps.map(end));
    const during = events.filter((request) => overlaps(request, step));
    const rows = events.map((request) => {
      const isBad = !request.status || request.status >= 400;
      const row = el("div", `dj-row dj-request${during.includes(request) ? " dj-now" : ""}`,
        el("span", "dj-name", el("span", isBad ? "dj-bad" : "", request.status ?? "no answer"),
          ` ${request.method} ${request.url} `, el("small", "dj-time", request.mode)),
        el("span", "dj-track", step && lane(step, total, "dj-window"), lane(request, total, `dj-bar${isBad ? " dj-failed" : ""}`)),
        el("span", "dj-time", duration(request.durationMs)));
      row.title = `Started at ${duration(request.startedAtMs)}`;
      return row;
    });
    return el("div", "",
      el("p", "dj-note", `${during.length} of ${events.length} requests during this step`,
        network.dropped ? `, ${network.dropped} more not recorded` : ""),
      network.shared ? el("p", "dj-note", "Several devices shared the proxy, so requests of other flows are listed too.") : null,
      el("div", "dj-rows", ...rows));
  };

  return { el, duration, copyButton, nodeAt, nodeAtClick, place, snippetSteps, snippetBox, overlaps, waterfall, networkPanel };
})();
