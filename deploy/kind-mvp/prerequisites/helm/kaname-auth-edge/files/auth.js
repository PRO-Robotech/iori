"use strict";

(() => {
  const base = "/iam/v1/auth/";
  const pathname = location.pathname;
  const registration = pathname === "/registration";
  const verification = pathname === "/verification";
  const returnTo = new URL(location.href).searchParams.getAll("returnTo");
  const authorize = "/iam/v1/authorize";
  const status = document.getElementById("status");
  const credentials = document.getElementById("credentials");
  const verify = document.getElementById("verification");
  const alternate = document.getElementById("alternate");
  let busy = false;
  class FormError extends Error {}

  function authorizationURL() {
    if (returnTo.length !== 1 || returnTo[0].length > 4096) return null;
    try {
      const target = new URL(returnTo[0], location.origin);
      if (target.origin === location.origin && target.pathname === authorize &&
          !target.username && !target.password && !target.hash) return target;
    } catch {
      return null;
    }
    return null;
  }

  const target = authorizationURL();
  function localPage(path) {
    const page = new URL(path, location.origin);
    if (target) page.searchParams.set("returnTo", target.href);
    return page.href;
  }

  document.getElementById("heading").textContent =
    verification ? "Подтверждение адреса" : registration ? "Регистрация в Kaname" : "Вход в Kaname";
  const hasLoginLink = registration || verification;
  alternate.href = localPage(hasLoginLink ? "/login" : "/registration");
  alternate.textContent = hasLoginLink ? "Войти" : "Зарегистрироваться";
  alternate.hidden = false;
  credentials.hidden = verification;
  verify.hidden = !verification;
  if (registration) {
    credentials.elements.password.autocomplete = "new-password";
    document.getElementById("otp-field").hidden = true;
    document.getElementById("credentials-submit").textContent = "Зарегистрироваться";
  }

  async function request(path, options = {}) {
    const response = await fetch(base + path, {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      ...options,
    });
    if (!response.ok) {
      if (response.status === 429) throw new FormError("Слишком много попыток. Попробуйте позже.");
      if (response.status >= 500) throw new FormError("Kaname временно недоступен. Попробуйте позже.");
      throw new FormError("Kaname отклонил запрос. Проверьте введённые данные.");
    }
    return response.json();
  }

  async function submit(verb, form, fields) {
    const { csrfToken } = await request("csrf?form=" + form);
    if (typeof csrfToken !== "string" || !csrfToken) throw new FormError("Не удалось начать операцию в Kaname.");
    return request(verb, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...fields, csrfToken }),
    });
  }

  async function perform(action) {
    if (busy) return;
    busy = true;
    status.textContent = "";
    try {
      await action();
    } catch (error) {
      status.textContent = error instanceof FormError ? error.message : "Не удалось связаться с Kaname.";
    } finally {
      busy = false;
    }
  }

  function complete(result) {
    if (result.session?.emailVerified === false) {
      location.assign(localPage("/verification"));
    } else if (result.session?.emailVerified === true) {
      if (target) location.assign(target.href);
      credentials.hidden = true;
      verify.hidden = true;
      status.textContent = "Адрес подтверждён. Вход в Kaname выполнен.";
    } else {
      throw new FormError("Не удалось подтвердить состояние сессии Kaname.");
    }
  }

  credentials.addEventListener("submit", event => {
    event.preventDefault();
    const password = credentials.elements.password;
    const otp = credentials.elements.otp;
    const fields = { email: credentials.elements.email.value, password: password.value };
    if (!registration && otp.value) fields.secondFactor = { method: "totp", code: otp.value };
    password.value = "";
    otp.value = "";
    const verb = registration ? "register" : "login";
    void perform(async () => complete(await submit(verb, verb, fields)));
  });

  verify.addEventListener("submit", event => {
    event.preventDefault();
    const input = verify.elements.code;
    const code = input.value;
    input.value = "";
    void perform(async () => complete(await submit("verify-email/confirm", "verify-email-confirm", { code })));
  });

  document.getElementById("resend").addEventListener("click", () => {
    void perform(async () => {
      await submit("verify-email", "verify-email", {});
      status.textContent = "Запрошено новое письмо с кодом.";
    });
  });
})();
