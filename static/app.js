(function () {
  const endpointSelect = document.getElementById("endpoint-select");
  const payloadInput = document.getElementById("payload-input");
  const payloadLabel = document.getElementById("payload-label");
  const testerForm = document.getElementById("tester-form");
  const compareBtn = document.getElementById("compare-btn");
  const directLink = document.getElementById("direct-link");
  const copyHttpBtn = document.getElementById("copy-http-btn");
  const requestLineEl = document.getElementById("request-line");

  const statusBadge = document.getElementById("status-badge");
  const responseMetaEl = document.getElementById("response-meta");
  const responseBodyEl = document.getElementById("response-body");
  const securityVerdictEl = document.getElementById("security-verdict");

  const matrixWrapper = document.getElementById("matrix-wrapper");
  const matrixPayloadLabel = document.getElementById("matrix-payload-label");
  const matrixBody = document.getElementById("matrix-body");

  const MATRIX_ENDPOINTS = [
    { label: "GET /download?file=...", endpoint: "/download", mode: "query", kind: "vulnerable" },
    { label: "GET /safe-download?file=...", endpoint: "/safe-download", mode: "query", kind: "protected" },
    { label: "GET /allowlist-download?file=...", endpoint: "/allowlist-download", mode: "query", kind: "protected" },
    { label: "GET /files-by-id/<file_id>", endpoint: "/files-by-id/", mode: "path", kind: "protected" },
  ];

  function getSelectedEndpoint() {
    const opt = endpointSelect.options[endpointSelect.selectedIndex];
    return {
      endpoint: opt.value,
      mode: opt.dataset.mode,
      kind: opt.dataset.kind,
    };
  }

  function buildTargetUrl(endpoint, mode, value) {
    const trimmed = value.trim();
    if (mode === "path") {
      return endpoint + encodeURIComponent(trimmed);
    }
    return endpoint + "?file=" + encodeURIComponent(trimmed);
  }

  function isTraversalAttempt(value) {
    const normalized = value.replace(/\\/g, "/");
    return (
      normalized.includes("..") ||
      normalized.startsWith("/") ||
      /^[a-zA-Z]:/.test(value) ||
      normalized.includes("lab-secret")
    );
  }

  function updateRequestPreview() {
    const current = getSelectedEndpoint();
    const url = buildTargetUrl(current.endpoint, current.mode, payloadInput.value);

    payloadLabel.innerHTML =
      current.mode === "path"
        ? "Path parameter <code>&lt;file_id&gt;</code>"
        : "Parameter <code>?file=</code>";

    requestLineEl.textContent = `GET ${url} HTTP/1.1`;
    directLink.href = url;
    responseMetaEl.textContent = `URL: ${url}`;
  }

  function extractReadableBody(rawText, contentType) {
    if (contentType && contentType.includes("text/html")) {
      try {
        const doc = new DOMParser().parseFromString(rawText, "text/html");
        const heading = doc.querySelector("h1")?.textContent?.trim();
        const message = doc.querySelector("p")?.textContent?.trim();
        if (heading || message) {
          return [heading, message].filter(Boolean).join(" — ");
        }
      } catch (_) {
        // Fallback to rawText
      }
    }
    return rawText || "(empty response body)";
  }

  async function executeRequest(endpoint, mode, value) {
    const url = buildTargetUrl(endpoint, mode, value);
    const start = performance.now();
    const res = await fetch(url, { method: "GET" });
    const elapsedMs = Math.round(performance.now() - start);
    const contentType = res.headers.get("Content-Type") || "—";
    const rawText = await res.text();
    const body = extractReadableBody(rawText, contentType);

    return {
      url,
      status: res.status,
      statusText: res.statusText,
      elapsedMs,
      body,
    };
  }

  function classifyResult(kind, status, payload) {
    const traversal = isTraversalAttempt(payload);
    if (kind === "vulnerable" && status === 200 && traversal) {
      return {
        badgeClass: "badge-exposed",
        verdictClass: "verdict-danger",
        verdict: "EXPOSED: Path traversal succeeded and returned a file outside uploads/.",
        outcome: "Exposed (Traversal Succeeded)",
      };
    }
    if (status === 200) {
      if (kind !== "vulnerable" && traversal) {
        return {
          badgeClass: "badge-exposed",
          verdictClass: "verdict-danger",
          verdict: "WARNING: Unexpected 200 on protected endpoint.",
          outcome: "Unexpected 200",
        };
      }
      return {
        badgeClass: "badge-ok",
        verdictClass: "verdict-safe",
        verdict: "200 OK: Authorized file served.",
        outcome: "Served Authorized File",
      };
    }
    if (status === 400 || status === 403 || status === 404) {
      return {
        badgeClass: "badge-blocked",
        verdictClass: "verdict-safe",
        verdict: `BLOCKED (${status}): Server rejected the request.`,
        outcome: `Blocked (${status})`,
      };
    }
    return {
      badgeClass: "badge-error",
      verdictClass: "verdict",
      verdict: `HTTP ${status}: File not found or unhandled error.`,
      outcome: `Error (${status})`,
    };
  }

  async function runSingleTest() {
    const current = getSelectedEndpoint();
    const payload = payloadInput.value;
    updateRequestPreview();

    statusBadge.className = "http-badge badge-neutral";
    statusBadge.textContent = "RUNNING...";

    try {
      const result = await executeRequest(current.endpoint, current.mode, payload);
      const verdict = classifyResult(current.kind, result.status, payload);

      statusBadge.className = `http-badge ${verdict.badgeClass}`;
      statusBadge.textContent = `${result.status} ${result.statusText}`.trim();
      responseMetaEl.textContent = `URL: ${result.url} · ${result.elapsedMs} ms`;
      responseBodyEl.textContent = result.body;
      securityVerdictEl.className = `verdict ${verdict.verdictClass}`;
      securityVerdictEl.textContent = verdict.verdict;
    } catch (err) {
      statusBadge.className = "http-badge badge-error";
      statusBadge.textContent = "ERROR";
      responseBodyEl.textContent = String(err);
      securityVerdictEl.className = "verdict verdict-danger";
      securityVerdictEl.textContent = "Failed to connect to Flask backend.";
    }
  }

  function escapeHtml(text) {
    return text
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function runComparisonMatrix() {
    const payload = payloadInput.value;
    matrixWrapper.hidden = false;
    matrixPayloadLabel.innerHTML = `Input: <code>${escapeHtml(payload || "(empty)")}</code>`;

    const results = await Promise.all(
      MATRIX_ENDPOINTS.map(async (ep) => {
        try {
          const res = await executeRequest(ep.endpoint, ep.mode, payload);
          const verdict = classifyResult(ep.kind, res.status, payload);
          return { ep, res, verdict };
        } catch (err) {
          return {
            ep,
            res: { status: "ERR", body: String(err) },
            verdict: { badgeClass: "badge-error", outcome: "Network Error" },
          };
        }
      })
    );

    matrixBody.innerHTML = results
      .map(({ ep, res, verdict }) => {
        const preview = escapeHtml(res.body.replace(/\s+/g, " ").trim());
        return `
          <tr>
            <td><code>${escapeHtml(ep.label)}</code></td>
            <td><span class="http-badge ${verdict.badgeClass}">${res.status}</span></td>
            <td>${escapeHtml(verdict.outcome)}</td>
            <td class="preview-cell" title="${preview}">${preview}</td>
          </tr>
        `;
      })
      .join("");
  }

  endpointSelect.addEventListener("change", () => {
    const current = getSelectedEndpoint();
    if (current.mode === "path" && payloadInput.value === "public.txt") {
      payloadInput.value = "public-001";
    } else if (current.mode === "query" && payloadInput.value === "public-001") {
      payloadInput.value = "public.txt";
    }
    updateRequestPreview();
  });

  payloadInput.addEventListener("input", updateRequestPreview);

  testerForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runSingleTest();
  });

  compareBtn.addEventListener("click", () => {
    runComparisonMatrix();
  });

  document.querySelectorAll(".try-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      endpointSelect.value = btn.dataset.endpoint;
      payloadInput.value = btn.dataset.payload;
      updateRequestPreview();
      runSingleTest();
      document.getElementById("playground").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  document.querySelectorAll(".compare-row-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      payloadInput.value = btn.dataset.payload;
      updateRequestPreview();
      runComparisonMatrix();
      document.getElementById("playground").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  copyHttpBtn.addEventListener("click", async () => {
    const current = getSelectedEndpoint();
    const url = buildTargetUrl(current.endpoint, current.mode, payloadInput.value);
    const rawHttp =
      `GET ${url} HTTP/1.1\n` +
      `Host: ${window.location.host || "127.0.0.1:5000"}\n` +
      `Connection: close`;
    try {
      await navigator.clipboard.writeText(rawHttp);
      copyHttpBtn.textContent = "Copied!";
      setTimeout(() => {
        copyHttpBtn.textContent = "Copy Burp Request";
      }, 1200);
    } catch (_) {
      copyHttpBtn.textContent = "Copy failed";
    }
  });

  updateRequestPreview();
})();
