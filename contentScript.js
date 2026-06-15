// contentScript.js – cross-domain telemetry + DOM signal monitoring
document.documentElement.setAttribute("data-darknet-shield", "active");

function rootDomainFromUrl(raw) {
  try {
    const u = new URL(raw, location.href);
    return u.hostname.toLowerCase();
  } catch {
    return "";
  }
}

function postEventToBackground(event) {
  chrome.runtime.sendMessage({
    type: "CROSS_DOMAIN_EVENT",
    payload: event,
  });
}

function sendDomainEvent(eventType, targetUrl, extra = {}) {
  const current = location.hostname.toLowerCase();
  const target = rootDomainFromUrl(targetUrl);
  postEventToBackground({
    event_type: eventType,
    url: location.href,
    request_url: targetUrl || "",
    current_domain: current,
    target_domain: target,
    referrer_domain: rootDomainFromUrl(document.referrer || ""),
    ...extra,
  });
}

// Form analysis: detect sensitive fields posted to another domain.
document.addEventListener(
  "submit",
  (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const action = form.action || location.href;
    const target = rootDomainFromUrl(action);
    const current = location.hostname.toLowerCase();
    const inputs = Array.from(form.querySelectorAll("input"));
    const hasPassword = inputs.some((i) => i.type === "password");
    const hasSensitiveName = inputs.some((i) => {
      const n = (i.name || "").toLowerCase();
      return (
        n.includes("password") ||
        n.includes("pass") ||
        n.includes("email") ||
        n.includes("otp") ||
        n.includes("pin") ||
        n.includes("card")
      );
    });
    const sensitive = hasPassword || hasSensitiveName;
    sendDomainEvent("form_submit", action, {
      sensitive_form_cross_domain: sensitive && target && current !== target,
      suspicious_keyword_hits: sensitive ? 2 : 0,
      request_path: form.action || "",
    });
  },
  true
);

function isHidden(el) {
  const style = getComputedStyle(el);
  return (
    style.display === "none" ||
    style.visibility === "hidden" ||
    parseFloat(style.opacity || "1") < 0.05 ||
    (el.offsetWidth <= 1 && el.offsetHeight <= 1)
  );
}

function scanHiddenEmbeds() {
  const current = location.hostname.toLowerCase();
  let hiddenIframeCount = 0;
  document.querySelectorAll("iframe[src]").forEach((fr) => {
    const target = rootDomainFromUrl(fr.src);
    if (target && target !== current && isHidden(fr)) hiddenIframeCount++;
  });

  let hiddenExternalScript = false;
  document.querySelectorAll("script[src]").forEach((sc) => {
    const target = rootDomainFromUrl(sc.src);
    if (target && target !== current && isHidden(sc)) hiddenExternalScript = true;
  });

  if (hiddenIframeCount > 0) {
    sendDomainEvent("iframe", location.href, {
      hidden_iframe_count: hiddenIframeCount,
    });
  }
  if (hiddenExternalScript) {
    sendDomainEvent("script", location.href, {
      hidden_script_external: true,
    });
  }
}

// Initial + mutation-time hidden embed checks
scanHiddenEmbeds();
const obs = new MutationObserver(() => scanHiddenEmbeds());
obs.observe(document.documentElement, { childList: true, subtree: true });

// Inject page-world hooks for fetch/XHR telemetry.
(function injectNetworkHooks() {
  const source = `
    (function() {
      function emit(type, url, method) {
        window.postMessage({
          source: "DNS_CROSS_DOMAIN_HOOK",
          event_type: type,
          request_url: String(url || ""),
          method: String(method || "GET")
        }, "*");
      }

      const originalFetch = window.fetch;
      if (originalFetch) {
        window.fetch = function(input, init) {
          try {
            const url = (typeof input === "string") ? input : (input && input.url);
            emit("fetch", url, init && init.method);
          } catch {}
          return originalFetch.apply(this, arguments);
        };
      }

      const origOpen = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function(method, url) {
        try { emit("xhr", url, method); } catch {}
        return origOpen.apply(this, arguments);
      };
    })();
  `;
  const script = document.createElement("script");
  script.textContent = source;
  (document.documentElement || document.head).appendChild(script);
  script.remove();
})();

window.addEventListener("message", (evt) => {
  if (evt.source !== window) return;
  const data = evt.data || {};
  if (data.source !== "DNS_CROSS_DOMAIN_HOOK") return;
  sendDomainEvent(data.event_type || "request", data.request_url || "", {
    request_method: data.method || "GET",
  });
});
