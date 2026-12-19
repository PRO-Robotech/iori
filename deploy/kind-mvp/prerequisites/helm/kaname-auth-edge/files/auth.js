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
  const heading = document.getElementById("heading");
  const forgot = document.getElementById("forgot-password");
  const reset = document.getElementById("password-recovery");
  const resetFields = document.getElementById("recovery-fields");
  const resetSubmit = document.getElementById("recovery-submit");
  const resetAgain = document.getElementById("recovery-again");
  const setup = document.getElementById("second-factor-setup");
  const skipSetup = document.getElementById("skip-totp");
  const confirmTOTP = document.getElementById("totp-confirm");
  const factorLabel = document.getElementById("factor-label");
  const switchFactor = document.getElementById("switch-factor");
  const key = document.getElementById("totp-key");
  const secret = document.getElementById("totp-secret");
  const recovery = document.getElementById("backup-codes");
  const recoveryList = document.getElementById("backup-code-list");
  const secondFactorEnabled = document.body.dataset.secondFactor === "true";
  const backupCodePattern = /^[0-9A-HJKMNP-TV-Z]{5}-?[0-9A-HJKMNP-TV-Z]{5}$/i;
  const pageRequests = new AbortController();
  let busy = false;
  let passwordRecovered = false;
  let useBackupCode = false;
  class FormError extends Error {
    constructor(message, status) {
      super(message);
      this.status = status;
    }
  }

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
  const needsSecondFactor = target?.searchParams.get("acr_values")?.trim() === "2";
  function localPage(path) {
    const page = new URL(path, location.origin);
    if (target) page.searchParams.set("returnTo", target.href);
    return page.href;
  }

  heading.textContent =
    verification ? "Подтверждение адреса" : registration ? "Регистрация в Kaname" : "Вход в Kaname";
  const hasLoginLink = registration || verification;
  alternate.href = localPage(hasLoginLink ? "/login" : "/registration");
  alternate.textContent = hasLoginLink ? "Войти" : "Зарегистрироваться";
  alternate.hidden = false;
  credentials.hidden = verification;
  verify.hidden = !verification;
  forgot.hidden = hasLoginLink;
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
      signal: pageRequests.signal,
      ...options,
    });
    if (!response.ok) {
      if (response.status === 429) throw new FormError("Слишком много попыток. Попробуйте позже.");
      if (response.status >= 500) throw new FormError("Kaname временно недоступен. Попробуйте позже.");
      throw new FormError("Kaname отклонил запрос. Проверьте введённые данные.", response.status);
    }
    const result = await response.json();
    pageRequests.signal.throwIfAborted();
    return result;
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
      if (!pageRequests.signal.aborted) {
        status.textContent = error instanceof FormError ? error.message : "Не удалось связаться с Kaname.";
      }
    } finally {
      busy = false;
    }
  }

  function showSignedIn() {
    clearSecondFactor();
    credentials.hidden = true;
    verify.hidden = true;
    heading.textContent = "Вход в Kaname";
    if (target) location.assign(target.href);
    status.textContent = "Адрес подтверждён. Вход в Kaname выполнен.";
  }

  function selectFactor(backup) {
    useBackupCode = backup;
    const input = confirmTOTP.elements.code;
    input.value = "";
    input.inputMode = backup ? "text" : "numeric";
    input.maxLength = backup ? 11 : 6;
    factorLabel.textContent = backup ? "Резервный код" : "Текущий код из приложения";
    switchFactor.textContent = backup ? "Использовать код из приложения" : "Использовать резервный код";
  }

  function clearSecondFactor() {
    setup.hidden = true;
    confirmTOTP.hidden = true;
    selectFactor(false);
    switchFactor.hidden = true;
    key.hidden = true;
    secret.textContent = "";
    recovery.hidden = true;
    recoveryList.replaceChildren();
  }

  async function complete(result) {
    if (result.session?.emailVerified === false) {
      location.assign(localPage("/verification"));
      return;
    }
    if (result.session?.emailVerified !== true) {
      throw new FormError("Не удалось подтвердить состояние сессии Kaname.");
    }
    const requireFactor = needsSecondFactor || passwordRecovered;
    if (!secondFactorEnabled || result.session.assuranceLevel === "2" || (target && !requireFactor)) {
      showSignedIn();
      return;
    }
    const { totp, accessKeys } = await request("second-factor");
    if (typeof totp?.enrolled !== "boolean" || typeof accessKeys?.available !== "boolean") {
      throw new FormError("Не удалось проверить состояние второго фактора.");
    }
    if (!requireFactor && (totp.enrolled || accessKeys.available)) {
      showSignedIn();
      return;
    }
    credentials.hidden = true;
    verify.hidden = true;
    heading.textContent = "Двухфакторный вход в Kaname";
    alternate.href = localPage("/login");
    alternate.textContent = "Войти заново";
    if (totp.enrolled) {
      confirmTOTP.hidden = false;
      switchFactor.hidden = false;
    } else if (!accessKeys.available) {
      setup.hidden = false;
      skipSetup.hidden = requireFactor;
    } else {
      throw new FormError("Для настройки второго фактора войдите в Kaname с ключом доступа.");
    }
  }

  async function submitSecondFactor(verb, form, fields) {
    try {
      return await submit(verb, form, fields);
    } catch (error) {
      if (error instanceof FormError && error.status === 403) {
        clearSecondFactor();
        throw new FormError("Войдите заново, чтобы подтвердить второй фактор.");
      }
      throw error;
    }
  }

  document.getElementById("enroll-totp").addEventListener("click", () => {
    if (setup.hidden) return;
    void perform(async () => {
      const result = await submitSecondFactor("second-factor/enroll", "second-factor", {});
      if (typeof result.secret !== "string" || !/^[A-Z2-7]{16,64}$/.test(result.secret)) {
        throw new FormError("Не удалось получить ключ для приложения-аутентификатора.");
      }
      secret.textContent = result.secret;
      key.hidden = false;
      setup.hidden = true;
      confirmTOTP.hidden = false;
    });
  });

  skipSetup.addEventListener("click", () => {
    if (!busy && !setup.hidden && !skipSetup.hidden) showSignedIn();
  });

  switchFactor.addEventListener("click", () => {
    if (busy || switchFactor.hidden || confirmTOTP.hidden) return;
    selectFactor(!useBackupCode);
    status.textContent = "";
    confirmTOTP.elements.code.focus();
  });

  confirmTOTP.addEventListener("submit", event => {
    event.preventDefault();
    if (busy || confirmTOTP.hidden) return;
    const input = confirmTOTP.elements.code;
    const code = useBackupCode ? input.value.trim() : input.value;
    input.value = "";
    if (!(useBackupCode ? backupCodePattern.test(code) : /^[0-9]{6}$/.test(code))) {
      status.textContent = useBackupCode ? "Введите резервный код Kaname." : "Введите шесть цифр из приложения-аутентификатора.";
      return;
    }
    const enrolling = !key.hidden;
    void perform(async () => {
      const result = enrolling
        ? await submitSecondFactor("second-factor/confirm", "second-factor", { code })
        : await submitSecondFactor("step-up", "step-up", {
          method: useBackupCode ? "lookup_secret" : "totp", code: useBackupCode ? code.replace("-", "") : code,
        });
      if (result.session?.emailVerified !== true || result.session.assuranceLevel !== "2") {
        throw new FormError("Kaname не подтвердил второй фактор.");
      }
      if (!enrolling) {
        showSignedIn();
        return;
      }
      clearSecondFactor();
      if (!Array.isArray(result.backupCodes) || result.backupCodes.length !== 10 ||
          !result.backupCodes.every(value => typeof value === "string" && backupCodePattern.test(value))) {
        throw new FormError("Второй фактор подтверждён. Не удалось показать резервные коды. Создайте новый набор в настройках Kaname.");
      }
      for (const value of result.backupCodes) {
        const item = document.createElement("li");
        item.textContent = value;
        recoveryList.append(item);
      }
      recovery.hidden = false;
      alternate.hidden = true;
    });
  });

  document.getElementById("codes-saved").addEventListener("click", () => {
    if (!busy && !recovery.hidden) showSignedIn();
  });

  function clearResetFields() {
    reset.elements.code.value = "";
    reset.elements.newPassword.value = "";
    reset.elements.confirmPassword.value = "";
  }

  function showRecoveryFields(visible) {
    clearResetFields();
    resetFields.hidden = resetFields.disabled = !visible;
    resetAgain.hidden = !visible;
    resetSubmit.textContent = visible ? "Сменить пароль" : "Запросить код";
    (visible ? reset.elements.code : reset.elements.email).focus();
  }

  function returnToLogin() {
    clearResetFields();
    credentials.elements.email.value = reset.elements.email.value;
    reset.hidden = true;
    credentials.hidden = alternate.hidden = false;
    heading.textContent = "Вход в Kaname";
    credentials.elements.password.focus();
  }

  forgot.addEventListener("click", () => {
    if (busy || forgot.hidden || credentials.hidden) return;
    reset.elements.email.value = credentials.elements.email.value;
    credentials.elements.password.value = credentials.elements.otp.value = "";
    credentials.hidden = alternate.hidden = true;
    reset.hidden = false;
    heading.textContent = "Восстановление доступа";
    status.textContent = "";
    showRecoveryFields(false);
  });

  document.getElementById("recovery-cancel").addEventListener("click", () => {
    if (busy || reset.hidden) return;
    returnToLogin();
    status.textContent = "";
  });

  resetAgain.addEventListener("click", () => {
    if (busy || reset.hidden || resetAgain.hidden) return;
    showRecoveryFields(false);
    status.textContent = "";
  });

  reset.addEventListener("submit", event => {
    event.preventDefault();
    if (busy || reset.hidden) return;
    const email = reset.elements.email.value;
    if (resetFields.disabled) {
      void perform(async () => {
        await submit("recovery", "recovery", { email });
        showRecoveryFields(true);
        status.textContent = "Если для этого адреса доступно восстановление, Kaname пришлёт письмо с кодом.";
      });
      return;
    }
    const { code, newPassword, confirmPassword } = reset.elements;
    const fields = { email, code: code.value.trim(), newPassword: newPassword.value };
    const passwordsMatch = newPassword.value === confirmPassword.value;
    clearResetFields();
    if (!passwordsMatch) {
      status.textContent = "Новый пароль и подтверждение не совпадают.";
      return;
    }
    void perform(async () => {
      let result;
      try {
        result = await submit("recovery/complete", "recovery-complete", fields);
      } catch (error) {
        if (error instanceof FormError && error.status === 401) {
          throw new FormError("Проверьте код из последнего письма или запросите новый.");
        }
        throw error;
      }
      if (result.session?.assuranceLevel !== "1") throw new FormError("Kaname не подтвердил смену пароля.");
      passwordRecovered = true;
      let message = "Пароль изменён. Войдите с новым паролем.";
      try {
        await submit("logout", "logout", {});
      } catch (error) {
        if (pageRequests.signal.aborted) throw error;
        message = "Пароль изменён. Не удалось закрыть сессию восстановления. Войдите с новым паролем.";
      }
      returnToLogin();
      status.textContent = message;
    });
  });

  window.addEventListener("pagehide", () => {
    pageRequests.abort();
    credentials.elements.password.value = "";
    credentials.elements.otp.value = "";
    verify.elements.code.value = "";
    clearResetFields();
    clearSecondFactor();
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) location.reload();
  });

  credentials.addEventListener("submit", event => {
    event.preventDefault();
    if (busy || credentials.hidden) return;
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
