/* Fraud Shield — Calm Editorial Login & Signup Script */

(function () {
  "use strict";

  const tabLogin = document.getElementById("tab-btn-login");
  const tabSignup = document.getElementById("tab-btn-signup");
  const tabs = [tabLogin, tabSignup];

  const authHeading = document.getElementById("auth-heading");
  const authSubtitle = document.getElementById("auth-subtitle");
  const authForm = document.getElementById("auth-form");
  const nameFieldGroup = document.getElementById("name-field-group");
  const nameInput = document.getElementById("auth-name");
  const emailInput = document.getElementById("auth-email");
  const passwordInput = document.getElementById("auth-password");
  const togglePasswordBtn = document.getElementById("toggle-password-btn");
  const authError = document.getElementById("auth-error");
  const authSubmitBtn = document.getElementById("auth-submit-btn");

  let mode = "login";

  function setHeading(beforeText, emText) {
    authHeading.textContent = "";
    authHeading.appendChild(document.createTextNode(beforeText));
    const em = document.createElement("em");
    em.textContent = emText;
    authHeading.appendChild(em);
  }

  function clearError() {
    authError.textContent = "";
    authError.classList.add("hidden");
  }

  function showError(message) {
    authError.textContent = message;
    authError.classList.remove("hidden");
  }

  function setMode(nextMode) {
    mode = nextMode === "signup" ? "signup" : "login";
    clearError();

    const isSignup = mode === "signup";
    tabLogin.classList.toggle("active", !isSignup);
    tabLogin.setAttribute("aria-selected", !isSignup ? "true" : "false");
    tabSignup.classList.toggle("active", isSignup);
    tabSignup.setAttribute("aria-selected", isSignup ? "true" : "false");

    nameFieldGroup.classList.toggle("hidden", !isSignup);
    nameInput.required = isSignup;

    if (isSignup) {
      setHeading("Create your ", "account");
      authSubtitle.textContent = "Save your private check history across visits.";
      passwordInput.setAttribute("autocomplete", "new-password");
      authSubmitBtn.textContent = "Create account";
    } else {
      setHeading("Welcome ", "back");
      authSubtitle.textContent = "Sign in to view your private message check history.";
      passwordInput.setAttribute("autocomplete", "current-password");
      authSubmitBtn.textContent = "Log in";
    }
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => {
      setMode(tab.getAttribute("data-mode"));
    });

    tab.addEventListener("keydown", (event) => {
      if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        event.preventDefault();
        const nextIdx = event.key === "ArrowRight" ? (idx + 1) % tabs.length : (idx + tabs.length - 1) % tabs.length;
        const nextTab = tabs[nextIdx];
        nextTab.focus();
        setMode(nextTab.getAttribute("data-mode"));
      }
    });
  });

  togglePasswordBtn.addEventListener("click", () => {
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    togglePasswordBtn.setAttribute("aria-pressed", showing ? "false" : "true");
    togglePasswordBtn.textContent = showing ? "Show password" : "Hide password";
  });

  authForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();

    const email = emailInput.value.trim();
    const password = passwordInput.value;
    const name = nameInput.value.trim();

    if (mode === "signup" && name.length < 1) {
      showError("Please enter your name.");
      nameInput.focus();
      return;
    }
    if (!email || email.indexOf("@") < 1 || email.indexOf(".") < 3) {
      showError("Please enter a valid email address.");
      emailInput.focus();
      return;
    }
    if (mode === "signup" && password.length < 8) {
      showError("Password must be at least 8 characters long.");
      passwordInput.focus();
      return;
    }
    if (mode === "login" && password.length < 1) {
      showError("Please enter your password.");
      passwordInput.focus();
      return;
    }

    const endpoint = mode === "signup" ? "/api/auth/signup" : "/api/auth/login";
    const payload =
      mode === "signup"
        ? { name, email, password }
        : { email, password };

    authSubmitBtn.disabled = true;
    authSubmitBtn.textContent = "Please wait...";

    try {
      const res = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || "Could not complete request. Please check your details.");
      }

      window.location.assign("/");
    } catch (err) {
      showError(err.message || "Something went wrong. Please try again.");
      authSubmitBtn.disabled = false;
      authSubmitBtn.textContent = mode === "signup" ? "Create account" : "Log in";
    }
  });

  // Check if user chose ?mode=signup in query string
  const params = new URLSearchParams(window.location.search);
  if (params.get("mode") === "signup") {
    setMode("signup");
  } else {
    setMode("login");
  }
})();
