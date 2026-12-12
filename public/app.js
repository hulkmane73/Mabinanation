"use strict";

const $ = (selector, root) => (root || document).querySelector(selector);
const $$ = (selector, root) => Array.from((root || document).querySelectorAll(selector));
const API_BASE = "";
const authPanel = $("#authPanel");
const appShell = $("#appShell");
const authForm = $("#authForm");
const authMessage = $("#authMessage");
const emailInput = $("#email");
const passwordInput = $("#password");
const submitButton = $("#submitButton");
let mode = "login";
let profile = null;
let activeView = "watch";

$("#year").textContent = String(new Date().getFullYear());

function setAuthMessage(text) {
  authMessage.textContent = text;
  authMessage.classList.toggle("visible", Boolean(text));
}
function setAppMessage(text, kind) {
  const el = $("#appMessage");
  el.textContent = text || "";
  el.className = "notice" + (text ? " visible" : "") + (kind ? " " + kind : "");
}
function friendlyError(error) {
  const code = error && error.message;
  if (code === "email_in_use") return "That email already has an account. Log in instead.";
  if (code === "invalid_credentials") return "The email or password is incorrect.";
  if (code === "invalid_input") return "Check the form and try again.";
  if (code === "account_disabled") return "This account is unavailable. Contact the site team.";
  if (code === "insufficient_funds") return "Your wallet does not have enough funds. MTN top-ups are not active yet.";
  if (code === "age_verification_required") return "Age verification must be reviewed before you can watch this video.";
  if (code === "creator_verification_required") return "Your age and creator applications must be approved before uploading.";
  if (code === "storage_not_configured") return "Private video storage is still being connected. Please try again later.";
  if (code === "model_verification_incomplete") return "Verify every person's adult status before approving this video.";
  if (code === "payments_not_configured") return "MTN MoMo top-ups are not configured yet.";
  return "The request could not be completed. Please try again.";
}
async function request(path, options) {
  const token = sessionStorage.getItem("mn_token");
  const headers = Object.assign({}, options && options.headers || {});
  if (token) headers.Authorization = "Bearer " + token;
  if (options && options.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const response = await fetch(API_BASE + path, Object.assign({}, options || {}, { headers }));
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
  $("#loginTab").classList.toggle("active", !registering);
  $("#registerTab").classList.toggle("active", registering);
  $("#loginTab").setAttribute("aria-selected", String(!registering));
  $("#registerTab").setAttribute("aria-selected", String(registering));
  $("#authHeading").textContent = registering ? "Create your account" : "Welcome back";
  $("#authHint").textContent = registering ? "Join Mabina Nation with your email address." : "Log in to continue to Mabina Nation.";
  $("#passwordHint").textContent = registering ? "Use at least 10 characters. Keep it private." : "Use the password you chose when you registered.";
  passwordInput.autocomplete = registering ? "new-password" : "current-password";
  submitButton.textContent = registering ? "Create account" : "Log in";
  setAuthMessage("");
}
function showAuth() {
  profile = null;
  appShell.classList.add("hidden");
  authPanel.classList.remove("hidden");
}
function showApp(nextProfile) {
  profile = nextProfile;
  authPanel.classList.add("hidden");
  appShell.classList.remove("hidden");
  $("#welcomeHeading").textContent = "Welcome to Mabina Nation";
  $("#accountEmail").textContent = profile.email || "";
  $("#accountStatus").textContent = "Account: " + profile.age_status + " · Creator: " + profile.creator_status;
  $("#adminNav").classList.toggle("hidden", !["admin", "moderator"].includes(profile.role));
  renderUploadGate();
  switchView(activeView);
}
function switchView(name) {
  if (name === "admin" && !profile) return;
  if (name === "admin" && !["admin", "moderator"].includes(profile.role)) return;
  activeView = name;
  $$(".nav-button").forEach(button => button.classList.toggle("active", button.dataset.view === name));
  $$(".view").forEach(view => view.classList.toggle("hidden", view.id !== "view-" + name));
  setAppMessage("");
  if (name === "watch") loadVideos();
  if (name === "wallet") loadWallet();
  if (name === "admin") loadAdmin();
  if (name === "upload") renderUploadGate();
}
async function authenticate(event) {
  event.preventDefault();
  setAuthMessage("");
  submitButton.disabled = true;
  try {
    const result = await request("/auth/" + mode, {
      method: "POST",
      body: JSON.stringify({ email: emailInput.value.trim(), password: passwordInput.value })
    });
    sessionStorage.setItem("mn_token", result.token);
    const me = await request("/auth/me");
    passwordInput.value = "";
    showApp(me);
  } catch (error) {
    setAuthMessage(error.status === 409 ? "That email already has an account. Log in instead." : friendlyError(error));
  } finally {
    submitButton.disabled = false;
  }
}
async function restoreSession() {
  const token = sessionStorage.getItem("mn_token");
  if (!token) return showAuth();
  try { showApp(await request("/auth/me")); }
  catch (error) {
    if ([401, 403, 404].includes(error.status)) {
      sessionStorage.removeItem("mn_token");
      showAuth();
    } else {
      setAuthMessage("Your account service is temporarily unavailable. Refresh to try again.");
      showAuth();
    }
  }
}
function formatUgx(value) {
  return "UGX " + new Intl.NumberFormat("en-UG").format(Number(value || 0));
}
function makeButton(label, className, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className || "secondary-button";
  button.textContent = label;
  button.addEventListener("click", handler);
  return button;
}
function emptyState(container, text) {
  const p = document.createElement("p");
  p.className = "muted";
  p.textContent = text;
  container.replaceChildren(p);
}
async function loadVideos() {
  const list = $("#videoList");
  emptyState(list, "Loading stories…");
  try {
    const videos = await request("/videos");
    if (!videos.length) return emptyState(list, "No approved videos yet. Check back soon.");
    list.replaceChildren();
    videos.forEach(video => {
      const card = document.createElement("article");
      card.className = "video-card";
      const heading = document.createElement("h3");
      heading.textContent = video.title;
      const price = document.createElement("p");
      price.className = "muted";
      price.textContent = formatUgx(video.price_ugx);
      const actions = document.createElement("div");
      actions.className = "button-row";
      const watch = makeButton(video.purchased ? "Watch" : (Number(video.price_ugx) === 0 ? "Get access" : "Buy video"), "primary-button compact", () => openVideo(video));
      watch.disabled = profile.age_status !== "verified";
      actions.appendChild(watch);
      const report = makeButton("Report", "text-button", async () => {
        const reason = window.prompt("Tell the moderation team why you are reporting this video.");
        if (!reason || !reason.trim()) return;
        try {
          await request("/reports", { method: "POST", body: JSON.stringify({ videoId: video.id, reason: reason.trim() }) });
          setAppMessage("Your report was sent. The video has been placed back in review.", "success");
          loadVideos();
        } catch (error) { setAppMessage(friendlyError(error), "warning"); }
      });
      actions.appendChild(report);
      card.append(heading, price, actions);
      list.appendChild(card);
    });
  } catch (error) {
    emptyState(list, friendlyError(error));
  }
}
async function openVideo(video) {
  if (profile.age_status !== "verified") {
    setAppMessage("Submit an age-verification reference under Upload and wait for moderator review before watching.", "warning");
    return;
  }
  try {
    if (!video.purchased) {
      await request("/videos/" + encodeURIComponent(video.id) + "/purchase", { method: "POST", body: "{}" });
      video.purchased = true;
      loadWallet();
    }
    const stream = await request("/videos/" + encodeURIComponent(video.id) + "/stream");
    const area = $("#playerArea");
    area.replaceChildren();
    const title = document.createElement("h3");
    title.textContent = video.title;
    const player = document.createElement("video");
    player.controls = true;
    player.preload = "metadata";
    player.src = stream.url;
    player.setAttribute("aria-label", video.title);
    area.append(title, player);
    area.classList.remove("hidden");
    area.scrollIntoView({ behavior: "smooth", block: "start" });
    await loadVideos();
  } catch (error) {
    setAppMessage(friendlyError(error), "warning");
  }
}
async function loadWallet() {
  try {
    const data = await request("/wallet");
    $("#walletBalance").textContent = formatUgx(data.balance_ugx);
  } catch (error) { setAppMessage(friendlyError(error), "warning"); }
}
function renderUploadGate() {
  const gate = $("#uploadGate");
  const ageForm = $("#ageFormWrap");
  const creatorForm = $("#creatorFormWrap");
  const uploadForm = $("#uploadForm");
  gate.replaceChildren();
  ageForm.classList.add("hidden");
  creatorForm.classList.add("hidden");
  uploadForm.classList.add("hidden");
  const p = document.createElement("p");
  p.className = "status-copy";
  if (profile.age_status !== "verified") {
    p.textContent = "Age status: " + profile.age_status + ". Submit a verification reference below; it will be checked by a moderator.";
    gate.appendChild(p);
    ageForm.classList.remove("hidden");
    return;
  }
  if (profile.creator_status !== "verified" || profile.role !== "creator") {
    p.textContent = "Your age is verified. Creator status: " + profile.creator_status + ".";
    gate.appendChild(p);
    creatorForm.classList.remove("hidden");
    $("#creatorApplyButton").disabled = profile.creator_status === "pending";
    $("#creatorApplyButton").textContent = profile.creator_status === "pending" ? "Application awaiting review" : "Apply as a creator";
    return;
  }
  p.textContent = "Your creator account is approved. Uploads remain private until a moderator reviews them.";
  gate.appendChild(p);
  uploadForm.classList.remove("hidden");
}
async function refreshProfile() {
  profile = await request("/auth/me");
  $("#accountStatus").textContent = "Account: " + profile.age_status + " · Creator: " + profile.creator_status;
  renderUploadGate();
}
async function submitAge(event) {
  event.preventDefault();
  const input = $("#ageReference");
  try {
    await request("/account/age-verification", {
      method: "POST",
      body: JSON.stringify({ providerReference: input.value.trim() })
    });
    input.value = "";
    await refreshProfile();
    setAppMessage("Your age-verification reference is in the moderator review queue.", "success");
  } catch (error) { setAppMessage(friendlyError(error), "warning"); }
}
async function applyCreator() {
  try {
    await request("/creator/apply", { method: "POST", body: "{}" });
    await refreshProfile();
    setAppMessage("Your creator application is in the review queue.", "success");
  } catch (error) { setAppMessage(friendlyError(error), "warning"); }
}
function addModelRow() {
  const wrapper = document.createElement("fieldset");
  wrapper.className = "model-row";
  const legend = document.createElement("legend");
  legend.textContent = "Person in video";
  wrapper.appendChild(legend);
  const fields = [
    ["Full name or stage name", "text", "modelName", 150],
    ["Age-verification reference", "text", "modelReference", 250],
    ["Signed consent release (PDF, JPG or PNG; max 10 MB)", "file", "releaseFile", 0]
  ];
  fields.forEach(([labelText, type, name, maxLength]) => {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = type;
    input.dataset.field = name;
    if (type === "file") input.accept = "application/pdf,image/jpeg,image/png";
    else { input.maxLength = Number(maxLength); input.required = true; }
    label.textContent = labelText;
    label.appendChild(input);
    wrapper.appendChild(label);
  });
  $("#modelsWrap").appendChild(wrapper);
}
async function putFile(url, file, headers) {
  const response = await fetch(url, { method: "PUT", headers: headers || {}, body: file });
  if (!response.ok) throw new Error("file_upload_failed");
}
async function uploadVideo(event) {
  event.preventDefault();
  const button = $("#uploadButton");
  const message = $("#uploadMessage");
  message.textContent = "";
  const videoFile = $("#videoFile").files[0];
  const rows = $$(".model-row", $("#modelsWrap"));
  if (!videoFile || rows.length < 1) { message.textContent = "Choose a video and add at least one person."; message.classList.add("visible"); return; }
  if (videoFile.size > 200 * 1024 * 1024) { message.textContent = "The video must be 200 MB or smaller."; message.classList.add("visible"); return; }
  const models = [];
  for (const row of rows) {
    const name = $("[data-field=modelName]", row).value.trim();
    const idVerificationRef = $("[data-field=modelReference]", row).value.trim();
    const releaseFile = $("[data-field=releaseFile]", row).files[0];
    if (!name || !idVerificationRef || !releaseFile) {
      message.textContent = "Enter each person's name and reference, and attach each signed release.";
      message.classList.add("visible");
      return;
    }
    if (releaseFile.size > 10 * 1024 * 1024) {
      message.textContent = "Each signed release must be 10 MB or smaller.";
      message.classList.add("visible");
      return;
    }
    models.push({
      name,
      idVerificationRef,
      releaseFileType: releaseFile.type,
      releaseFileSize: releaseFile.size,
      file: releaseFile
    });
  }
  const payload = {
    title: $("#videoTitle").value.trim(),
    priceUgx: Number($("#videoPrice").value),
    acceptsContentRules: $("#contentRules").checked,
    fileType: videoFile.type,
    fileSize: videoFile.size,
    models: models.map(({ name, idVerificationRef, releaseFileType, releaseFileSize }) => ({ name, idVerificationRef, releaseFileType, releaseFileSize }))
  };
  button.disabled = true;
  button.textContent = "Preparing private uploads…";
  try {
    const signed = await request("/videos", { method: "POST", body: JSON.stringify(payload) });
    const transfers = [putFile(signed.uploadUrl, videoFile, signed.uploadHeaders)];
    signed.releaseUploads.forEach(item => {
      transfers.push(putFile(item.uploadUrl, models[item.modelIndex].file, item.uploadHeaders));
    });
    button.textContent = "Uploading…";
    await Promise.all(transfers);
    await request("/videos/" + encodeURIComponent(signed.id) + "/complete", { method: "POST", body: "{}" });
    $("#uploadForm").reset();
    $("#modelsWrap").replaceChildren();
    addModelRow();
    message.textContent = "Upload received. It is private and waiting for moderator review.";
    message.classList.add("visible");
    setAppMessage("Video submitted for review.", "success");
  } catch (error) {
    message.textContent = error.message === "file_upload_failed"
      ? "A private file upload did not finish. Please start the upload again."
      : friendlyError(error);
    message.classList.add("visible");
  } finally {
    button.disabled = false;
    button.textContent = "Upload for review";
  }
}
function queueItem(title, detail) {
  const item = document.createElement("article");
  item.className = "queue-item";
  const h = document.createElement("strong");
  h.textContent = title;
  const p = document.createElement("p");
  p.textContent = detail;
  item.append(h, p);
  return item;
}
function addDecisionButtons(item, options) {
  const actions = document.createElement("div");
  actions.className = "button-row";
  options.forEach(option => actions.appendChild(makeButton(option.label, option.className || "secondary-button compact", option.run)));
  item.appendChild(actions);
}
async function decide(path, payload, successText) {
  try {
    await request(path, { method: "POST", body: JSON.stringify(payload) });
    setAppMessage(successText, "success");
    await loadAdmin();
    await refreshProfile();
  } catch (error) { setAppMessage(friendlyError(error), "warning"); }
}
async function loadAdmin() {
  if (!profile || !["admin", "moderator"].includes(profile.role)) return;
  const targets = [
    ["ageQueue", "/mod/age-queue"],
    ["creatorQueue", "/mod/creator-queue"],
    ["contentQueue", "/mod/content-queue"],
    ["reportQueue", "/mod/reports"]
  ];
  const results = await Promise.all(targets.map(async ([id, path]) => {
    try { return [id, await request(path), null]; }
    catch (error) { return [id, [], error]; }
  }));
  for (const [id, rows, error] of results) {
    const container = $("#" + id);
    container.replaceChildren();
    if (error) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = friendlyError(error);
      container.appendChild(p);
      continue;
    }
    if (!rows.length) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "Nothing waiting for review.";
      container.appendChild(p);
      continue;
    }
    rows.forEach(row => {
      if (id === "ageQueue") {
        const item = queueItem(row.email, "Reference: " + row.age_verification_ref);
        addDecisionButtons(item, [
          { label: "Mark checked", className: "primary-button compact", run: () => decide("/mod/users/" + row.id + "/age-decision", { verified: true }, "Age verification approved.") },
          { label: "Reject", className: "secondary-button compact", run: () => decide("/mod/users/" + row.id + "/age-decision", { verified: false }, "Age verification rejected.") }
        ]);
        container.appendChild(item);
      } else if (id === "creatorQueue") {
        const item = queueItem(row.email, "Age status: " + row.age_status);
        addDecisionButtons(item, [
          { label: "Approve creator", className: "primary-button compact", run: () => decide("/mod/users/" + row.id + "/creator-decision", { approve: true }, "Creator approved.") },
          { label: "Reject", className: "secondary-button compact", run: () => decide("/mod/users/" + row.id + "/creator-decision", { approve: false }, "Creator application rejected.") }
        ]);
        container.appendChild(item);
      } else if (id === "contentQueue") {
        const item = queueItem(row.title, "Status: " + row.status);
        (row.models || []).forEach(model => {
          const modelBox = document.createElement("div");
          modelBox.className = "model-review";
          const detail = document.createElement("p");
          detail.textContent = model.model_name + " · reference: " + model.id_verification_ref + " · adult checked: " + (model.verified_adult ? "yes" : "no");
          modelBox.appendChild(detail);
          modelBox.appendChild(makeButton("Open signed release", "text-button", async () => {
            try {
              const result = await request("/mod/models/" + encodeURIComponent(model.id) + "/release");
              window.open(result.url, "_blank", "noopener,noreferrer");
            } catch (error) { setAppMessage(friendlyError(error), "warning"); }
          }));
          addDecisionButtons(modelBox, [
            { label: "Verify adult", className: "secondary-button compact", run: () => decide("/mod/models/" + model.id + "/decision", { verifiedAdult: true }, "Model status updated.") },
            { label: "Not verified", className: "secondary-button compact", run: () => decide("/mod/models/" + model.id + "/decision", { verifiedAdult: false }, "Model status updated.") }
          ]);
          item.appendChild(modelBox);
        });
        addDecisionButtons(item, [
          { label: "Approve video", className: "primary-button compact", run: () => decide("/mod/videos/" + row.id + "/decision", { approve: true }, "Video approved and listed.") },
          { label: "Reject video", className: "secondary-button compact", run: () => decide("/mod/videos/" + row.id + "/decision", { approve: false }, "Video rejected.") }
        ]);
        container.appendChild(item);
      } else if (id === "reportQueue") {
        const item = queueItem(row.title, row.reason);
        addDecisionButtons(item, [
          { label: "Action report", className: "primary-button compact", run: () => decide("/mod/reports/" + row.id + "/decision", { status: "actioned" }, "Report action recorded.") },
          { label: "Dismiss report", className: "secondary-button compact", run: () => decide("/mod/reports/" + row.id + "/decision", { status: "dismissed" }, "Report dismissed.") }
        ]);
        container.appendChild(item);
      }
    });
  }
}

$("#loginTab").addEventListener("click", () => setMode("login"));
$("#registerTab").addEventListener("click", () => setMode("register"));
$("#logoutButton").addEventListener("click", () => {
  sessionStorage.removeItem("mn_token");
  setMode("login");
  showAuth();
});
authForm.addEventListener("submit", authenticate);
$$(".nav-button").forEach(button => button.addEventListener("click", () => switchView(button.dataset.view)));
$("#refreshVideos").addEventListener("click", loadVideos);
$("#refreshAdmin").addEventListener("click", loadAdmin);
$("#ageForm").addEventListener("submit", submitAge);
$("#creatorApplyButton").addEventListener("click", applyCreator);
$("#addModelButton").addEventListener("click", addModelRow);
$("#uploadForm").addEventListener("submit", uploadVideo);
$("#modelsWrap").replaceChildren();
addModelRow();
restoreSession();