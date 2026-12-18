(() => {
  if (window !== top || location.protocol !== "https:") return;
  const visible = (selector, matches = () => true) => Array.from(document.querySelectorAll(selector))
    .find(node => {
      if (!matches(node) || node.closest(".moveOffScreen")) return false;
      const rect = node.getBoundingClientRect();
      const style = getComputedStyle(node);
      return !node.disabled && !node.readOnly && !node.closest('[aria-hidden="true"]')
        && rect.width > 10 && rect.height > 10 && rect.left >= 0 && rect.top >= 0
        && rect.left < window.innerWidth && rect.top < window.innerHeight
        && style.display !== "none" && style.visibility !== "hidden" && style.opacity !== "0";
    });
  const set = (node, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(node, value);
    for (const name of ["input", "change"]) node.dispatchEvent(new Event(name, { bubbles: true }));
  };
  function fill(username, password) {
    clearInterval(window.__vpnFillTimer);
    const timer = setInterval(() => {
      const error = visible('#usernameError, #passwordError, .alert-error, .alert-danger');
      if (error?.textContent.trim()) {
        clearInterval(timer);
        sessionStorage.setItem("vpn:blocked", "1");
        return;
      }
      if (sessionStorage.getItem("vpn:blocked")) return clearInterval(timer);
      if (username && !sessionStorage.getItem("vpn:account")) {
        const account = visible("#tilesHolder [data-test-id]",
          node => node.dataset.testId.toLowerCase() === username.toLowerCase());
        if (account) {
          sessionStorage.setItem("vpn:account", "1");
          account.click();
          return;
        }
      }
      const user = visible('input[name="loginfmt"], #userNameInput, input[name="identifier"], #okta-signin-username, input[type="email"], input[name*="user" i]',
        node => ["text", "email", "tel"].includes(node.type));
      const pass = visible('input[type="password"][name="credentials.passcode"]') ?? visible('input[type="password"]');
      const stay = visible("#KmsiCheckboxField");
      const field = user || pass || stay;
      if (!field) return;
      const step = user ? "username" : pass ? "password" : "stay";
      const combined = user && pass && user.form && user.form === pass.form;
      const protectedField = node => /\b(one-time-code|new-password)\b/.test(node.autocomplete);
      if (protectedField(field) || (combined && protectedField(pass))) return;
      const key = "vpn:" + step;
      if (sessionStorage.getItem(key)) return;
      const submit = visible('#idSIButton9, #submitButton, #okta-signin-submit, button[type="submit"], input[type="submit"]');
      if (!submit || (field.form && submit.form && field.form !== submit.form)) return;
      try {
        const action = submit.getAttribute("formaction") ?? field.form?.getAttribute("action");
        if (new URL(action || location.href, location.href).origin !== location.origin) return;
      } catch {
        return;
      }
      if (user?.value && user.value.toLowerCase() !== username.toLowerCase()) return;
      if ((step === "password" || combined) && pass.value) return;
      sessionStorage.setItem(key, "1");
      if (step === "username") {
        set(user, username);
        if (combined) set(pass, password);
      } else if (step === "password") {
        set(pass, password);
      } else {
        if (!stay.checked) stay.click();
        clearInterval(timer);
      }
      submit.click();
    }, 250);
    window.__vpnFillTimer = timer;
    setTimeout(() => clearInterval(timer), 30000);
  }
  Object.defineProperty(window, "fillVpnLogin", { value: fill });
})();
