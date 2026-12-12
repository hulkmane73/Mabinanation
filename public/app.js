"use strict";

const API_BASE = "";
const authPanel = document.getElementById("authPanel");
const accountPanel = document.getElementById("accountPanel");
const authForm = document.getElementById("authForm");
const message = document.getElementById("message");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const submitButton = document.getElementById("submitButton");
let mode = "login";

document.getElementById("year").textContent = String(new Date().getFullYear());

function setMessage(text) {
  message.textContent = text;
  message.classList.toggle("visible", Boolean(text));
}

function friendlyError(error) {
  if (error.message === "email_in_use") return "That email already has an account. Log in instead.";
  if (error.message === "invalid_credentials") return "The email or password is incorrect.";
  if (error.message === "invalid_input") return "Enter a valid email and a password with at least 10 characters.";
  if (error.message === "account_disabled") return "This account is unavailable. Contact the site team.";
  return "We could not reach the service. Please try again in a moment.";
}

async function request(path, options) {
  const response = await fetch(API_BASE + path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) }
  });
  let data = {};
  try { data = await response.json(); } catch {}
  if (!response.ok) {
    const error = new Error(data.error || "request_failed");
    error.status = response.status;
    throw error;
  }
  return data;
}

function setMode(nextMode) {
  mode = nextMode;
  const registering = mode === "register";
  document.getElementById("loginTab").classList.toggle("active", !registering);
  document.getElementById("registerTab").classList.toggle("active", registering);
  document.getElementById("loginTab").setAttribute("aria-selected", String(!registering));
  document.getElementById("registerTab").setAttribute("aria-selected", String(registering));
  document.getElementById("authHeading").textContent = registering ? "Create your account" : "Welcome back";
  document.getElementById("authHint").textContent = registering
    ? "Join Mabina Nation with your email address."
    : "Log in to continue to Mabina Nation.";
  document.getElementById("passwordHint").textContent = registering
    ? "Use at least 10 characters. Keep it private."
    : "Use the password you chose when you registered.";
  passwordInput.autocomplete = registering ? "new-password" : "current-password";
  submitButton.textContent = registering ? "Create account" : "Log in";
  setMessage("");
}

function showAccount(profile) {
  authPanel.classList.add("hidden");
  accountPanel.classList.remove("hidden");
  document.getElementById("accountEmail").textContent = profile.email || "";
  document.getElementById("welcomeHeading").textContent = "You’re signed in.";
}

function showAuth() {
  accountPanel.classList.add("hidden");
  authPanel.classList.remove("hidden");
}

async function authenticate(event) {
  event.preventDefault();
  setMessage("");
  submitButton.disabled = true;

  try {
    const result = await request("/auth/" + mode, {
      method: "POST",
      body: JSON.stringify({
        email: emailInput.value.trim(),
        password: passwordInput.value
      })
    });
    sessionStorage.setItem("mn_token", result.token);
    const profile = await request("/auth/me", {
      headers: { Authorization: "Bearer " + result.token }
    });
    passwordInput.value = "";
    showAccount(profile);
  } catch (error) {
    if (error.status === 409 && mode === "register") {
      setMessage("That email already has an account. Log in instead.");
    } else {
      setMessage(friendlyError(error));
    }
  } finally {
    submitButton.disabled = false;
  }
}

async function restoreSession() {
  const token = sessionStorage.getItem("mn_token");
  if (!token) return showAuth();

  try {
    const profile = await request("/auth/me", {
      headers: { Authorization: "Bearer " + token }
    });
    showAccount(profile);
  } catch (error) {
    if (error.status === 401 || error.status === 403 || error.status === 404) {
      sessionStorage.removeItem("mn_token");
      showAuth();
      return;
    }
    setMessage("Your account service is temporarily unavailable. Refresh to try again.");
  }
}

document.getElementById("loginTab").addEventListener("click", () => setMode("login"));
document.getElementById("registerTab").addEventListener("click", () => setMode("register"));
document.getElementById("logoutButton").addEventListener("click", () => {
  sessionStorage.removeItem("mn_token");
  setMode("login");
  showAuth();
});
authForm.addEventListener("submit", authenticate);
restoreSession();
