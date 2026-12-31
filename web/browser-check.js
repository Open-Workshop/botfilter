(() => {
  // browser-signals.js
  function browserSignals() {
    return {
      webdriver: navigator.webdriver === true,
      languages: navigator.languages?.length || 0,
      screen_width: screen.width || 0,
      screen_height: screen.height || 0
    };
  }

  // check-page.js
  var script = document.currentScript;
  var endpoint = new URL(".", script.src);
  async function backgroundCheck(id) {
    const response = await fetch(new URL("background", endpoint), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      keepalive: true,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, signals: browserSignals() })
    });
    if (response.status === 403 || response.ok && (await response.json()).challenge) {
      window.location.reload();
    }
  }
  async function check() {
    const attempt = "botfilter:browser-check:" + location.pathname + location.search;
    try {
      const previous = Number(sessionStorage.getItem(attempt));
      if (previous && Date.now() - previous < 15e3) {
        sessionStorage.removeItem(attempt);
        throw new Error("\u041F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u043D\u0435 \u0441\u043E\u0445\u0440\u0430\u043D\u0438\u043B\u0430\u0441\u044C. \u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435, \u0440\u0430\u0437\u0440\u0435\u0448\u0435\u043D\u044B \u043B\u0438 cookie, \u0438 \u043E\u0431\u043D\u043E\u0432\u0438\u0442\u0435 \u0441\u0442\u0440\u0430\u043D\u0438\u0446\u0443.");
      }
    } catch (error) {
      if (!(error instanceof DOMException)) throw error;
    }
    const signals = browserSignals();
    const response = await fetch(new URL("browser-check", endpoint), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket: script.dataset.ticket, signals })
    });
    if (response.status === 403) {
      document.title = "\u0414\u043E\u0441\u0442\u0443\u043F \u043E\u0433\u0440\u0430\u043D\u0438\u0447\u0435\u043D";
      const status = document.querySelector("[role=status]");
      status.textContent = "\u0414\u043E\u0441\u0442\u0443\u043F \u043E\u0433\u0440\u0430\u043D\u0438\u0447\u0435\u043D.";
      document.querySelector("main").replaceChildren(status);
      return;
    }
    if (!response.ok) throw new Error("\u041F\u0440\u043E\u0432\u0435\u0440\u043A\u0430 \u0432\u0440\u0435\u043C\u0435\u043D\u043D\u043E \u043D\u0435\u0434\u043E\u0441\u0442\u0443\u043F\u043D\u0430. \u041E\u0431\u043D\u043E\u0432\u0438\u0442\u0435 \u0441\u0442\u0440\u0430\u043D\u0438\u0446\u0443.");
    try {
      sessionStorage.setItem(attempt, String(Date.now()));
    } catch {
    }
    window.location.reload();
  }
  if (script.dataset.background) {
    backgroundCheck(script.dataset.background).catch(() => {
    });
  } else check().catch((error) => {
    document.querySelector("progress").hidden = true;
    document.querySelector("[role=status]").textContent = error.message || "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043F\u0440\u043E\u0432\u0435\u0440\u0438\u0442\u044C \u0431\u0440\u0430\u0443\u0437\u0435\u0440.";
  });
})();
