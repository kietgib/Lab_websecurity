(function () {
  const endpointButtons = Array.from(document.querySelectorAll(".endpoint-btn"));
  const payloadInput = document.getElementById("payload-input");
  const payloadLabel = document.getElementById("payload-label");
  const testerForm = document.getElementById("tester-form");
  const presetChips = Array.from(document.querySelectorAll(".chip"));
  const compareBtn = document.getElementById("compare-btn");
  const directLink = document.getElementById("direct-link");
  const copyHttpBtn = document.getElementById("copy-http-btn");

  const statusBadge = document.getElementById("status-badge");
  const rawRequestEl = document.getElementById("raw-request");
  const metaUrlEl = document.getElementById("meta-url");
  const metaTypeEl = document.getElementById("meta-type");
  const metaDispEl = document.getElementById("meta-disp");
  const metaTimeEl = document.getElementById("meta-time");
  const responseBodyEl = document.getElementById("response-body");
  const securityVerdictEl = document.getElementById("security-verdict");
  const matrixPayloadLabel = document.getElementById("matrix-payload-label");
  const matrixBody = document.getElementById("matrix-body");

  let selectedEndpoint = {
    endpoint: "/download",
    mode: "query",
    kind: "vulnerable",
  };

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
    const value = payloadInput.value;
    const url = buildTargetUrl(selectedEndpoint.endpoint, selectedEndpoint.mode, value);

    payloadLabel.innerHTML =
      selectedEndpoint.mode === "path"
        ? "Path parameter: <code>/files-by-id/&lt;file_id&gt;</code>"
        : "Query parameter: <code>?file=</code>";

    rawRequestEl.textContent =
      `GET ${url} HTTP/1.1\n` +
      `Host: ${window.location.host || "127.0.0.1:5000"}\n` +
      `Connection: close`;

    directLink.href = url;
    metaUrlEl.textContent = url;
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
    const disposition = res.headers.get("Content-Disposition") || "—";
    const rawText = await res.text();
    const readableBody = extractReadableBody(rawText, contentType);

    return {
      url,
      status: res.status,
      statusText: res.statusText,
      contentType,
      disposition,
      elapsedMs,
      body: readableBody,
    };
  }

  function classifyResult(kind, status, payload) {
    const traversal = isTraversalAttempt(payload);
    if (kind === "vulnerable" && status === 200 && traversal) {
      return {
        badgeClass: "badge-exposed",
        verdictClass: "verdict-danger",
        verdict: "EXPOSED: Path traversal returned file outside uploads/",
        outcome: "Exposed (Traversal Succeeded)",
      };
    }
    if (status === 200) {
      if (kind !== "vulnerable" && traversal) {
        return {
          badgeClass: "badge-exposed",
          verdictClass: "verdict-danger",
          verdict: "WARNING: Unexpected 200 on protected endpoint",
          outcome: "Unexpected 200",
        };
      }
      return {
        badgeClass: "badge-ok",
        verdictClass: "verdict-safe",
        verdict: "200 OK: Authorized file served",
        outcome: "Served Authorized File",
      };
    }
    if (status === 400 || status === 403 || status === 404) {
      return {
        badgeClass: "badge-blocked",
        verdictClass: "verdict-safe",
        verdict: `BLOCKED (${status}): Request rejected by server check`,
        outcome: `Blocked (${status})`,
      };
    }
    return {
      badgeClass: "badge-error",
      verdictClass: "verdict-text",
      verdict: `HTTP ${status}: File not found or unhandled error`,
      outcome: `Error (${status})`,
    };
  }

  async function runSingleTest() {
    const payload = payloadInput.value;
    updateRequestPreview();

    statusBadge.className = "http-badge badge-neutral";
    statusBadge.textContent = "SENDING...";

    try {
      const result = await executeRequest(
        selectedEndpoint.endpoint,
        selectedEndpoint.mode,
        payload
      );
      const verdict = classifyResult(selectedEndpoint.kind, result.status, payload);

      statusBadge.className = `http-badge ${verdict.badgeClass}`;
      statusBadge.textContent = `${result.status} ${result.statusText}`.trim();

      metaUrlEl.textContent = result.url;
      metaTypeEl.textContent = result.contentType;
      metaDispEl.textContent = result.disposition;
      metaTimeEl.textContent = `${result.elapsedMs} ms`;
      responseBodyEl.textContent = result.body;

      securityVerdictEl.className = `verdict-text ${verdict.verdictClass}`;
      securityVerdictEl.textContent = verdict.verdict;
    } catch (err) {
      statusBadge.className = "http-badge badge-error";
      statusBadge.textContent = "NETWORK ERROR";
      responseBodyEl.textContent = String(err);
      securityVerdictEl.className = "verdict-text verdict-danger";
      securityVerdictEl.textContent = "Failed to reach backend";
    }
  }

  const MATRIX_ENDPOINTS = [
    {
      label: "GET /download?file=...",
      endpoint: "/download",
      mode: "query",
      kind: "vulnerable",
      defense: "None (<code>(UPLOAD_DIR / filename).resolve()</code>)",
    },
    {
      label: "GET /safe-download?file=...",
      endpoint: "/safe-download",
      mode: "query",
      kind: "protected",
      defense: "<code>is_unsafe_filename()</code> + <code>relative_to(root)</code>",
    },
    {
      label: "GET /allowlist-download?file=...",
      endpoint: "/allowlist-download",
      mode: "query",
      kind: "protected",
      defense: "<code>ALLOWED_FILES</code> + <code>validate_file_path()</code>",
    },
    {
      label: "GET /files-by-id/&lt;file_id&gt;",
      endpoint: "/files-by-id/",
      mode: "path",
      kind: "protected",
      defense: "<code>FILE_ID_MAP</code> lookup + <code>relative_to(root)</code>",
    },
  ];

  function escapeHtml(text) {
    return text
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function runComparisonMatrix() {
    const payload = payloadInput.value;
    matrixPayloadLabel.innerHTML = `Payload: <code>${escapeHtml(payload || "(empty)")}</code>`;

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
            <td><code>${ep.label}</code></td>
            <td>${ep.defense}</td>
            <td><span class="http-badge ${verdict.badgeClass}">${res.status}</span></td>
            <td>${escapeHtml(verdict.outcome)}</td>
            <td class="preview-cell" title="${preview}">${preview}</td>
          </tr>
        `;
      })
      .join("");
  }

  endpointButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      endpointButtons.forEach((item) => item.classList.remove("active"));
      btn.classList.add("active");

      const prevMode = selectedEndpoint.mode;
      selectedEndpoint = {
        endpoint: btn.dataset.endpoint,
        mode: btn.dataset.mode,
        kind: btn.dataset.kind,
      };

      if (prevMode !== selectedEndpoint.mode) {
        if (selectedEndpoint.mode === "path" && payloadInput.value === "public.txt") {
          payloadInput.value = "public-001";
        } else if (selectedEndpoint.mode === "query" && payloadInput.value === "public-001") {
          payloadInput.value = "public.txt";
        }
      }

      updateRequestPreview();
    });
  });

  presetChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      const targetMode = chip.dataset.forMode;
      if (targetMode === "path" && selectedEndpoint.mode !== "path") {
        const pathBtn = endpointButtons.find((b) => b.dataset.mode === "path");
        pathBtn?.click();
      }
      payloadInput.value = chip.dataset.payload;
      updateRequestPreview();
      runSingleTest();
    });
  });

  payloadInput.addEventListener("input", updateRequestPreview);

  testerForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runSingleTest();
  });

  compareBtn.addEventListener("click", () => {
    runComparisonMatrix();
  });

  copyHttpBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(rawRequestEl.textContent);
      copyHttpBtn.textContent = "Copied!";
      setTimeout(() => {
        copyHttpBtn.textContent = "Copy";
      }, 1200);
    } catch (_) {
      copyHttpBtn.textContent = "Failed";
    }
  });

  updateRequestPreview();
})();
