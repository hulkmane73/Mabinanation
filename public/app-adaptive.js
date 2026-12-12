"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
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
let membership = null;
let activeView = "watch";
let videoCatalog = [];
let videoPreviewObserver = null;
let videoNetworkCleanup = null;
let coverPreviewObjectUrl = "";
let coverPreviewToken = 0;
let coverPreviewTimer = 0;
let pendingPayment = null;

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
function setWalletMessage(text, kind) {
  const el = $("#walletMessage");
  el.textContent = text || "";
  el.classList.toggle("visible", Boolean(text));
  el.dataset.kind = kind || "";
}
function friendlyError(error) {
  const code = error && error.message;
  if (code === "email_in_use") return "That email already has an account. Log in instead.";
  if (code === "invalid_credentials") return "The email or password is incorrect.";
  if (code === "invalid_input") return "Check the form and try again.";
  if (code === "invalid_phone") return "Enter a valid MTN Uganda number, such as 077… or +256… .";
  if (code === "account_disabled") return "This account is unavailable. Contact the site team.";
  if (code === "membership_required") return "An active UGX 10,000 monthly membership is required. Open Membership & wallet to activate it.";
  if (code === "insufficient_funds") return "Your wallet does not have enough funds.";
  if (code === "creator_verification_required") return "Creator verification is required for this action.";
  if (code === "storage_not_configured") return "Private video storage is not available yet. Please try again later.";
  if (code === "model_verification_incomplete") return "Verify each person shown as an adult before approving this video.";
  if (code === "payments_not_configured") return "MTN MoMo checkout is not configured yet. No payment was taken.";
  if (code === "trial_active") return "Your 20-day free trial is still active. No membership payment is needed yet.";
  if (code === "payment_provider_unavailable") return "MTN checkout could not start. Please try again later.";
  if (code === "cannot_buy_own_video") return "You can preview your own approved video from its Watch button.";
  if (code === "purchase_required") return "Buy this video before watching it.";
  if (code === "video_unavailable") return "This video is not available right now.";
  return "The request could not be completed. Please try again.";
}
async function request(path, options = {}) {
  const token = sessionStorage.getItem("mn_token");
  const headers = Object.assign({}, options.headers || {});
  if (token) headers.Authorization = "Bearer " + token;
  if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(API_BASE + path, Object.assign({}, options, { headers }));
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
  $("#authHint").textContent = registering
    ? "Create your free account. Uploading and watching are free for the first 20 days."
    : "Log in to continue to Mabina Nation.";
  $("#passwordHint").textContent = registering
    ? "Use at least 10 characters. Keep it private."
    : "Use the password you chose when you registered.";
  passwordInput.autocomplete = registering ? "new-password" : "current-password";
  submitButton.textContent = registering ? "Create account" : "Log in";
  setAuthMessage("");
}
function showAuth() {
  profile = null;
  membership = null;
  appShell.classList.add("hidden");
  authPanel.classList.remove("hidden");
}
function updateAccountStatus() {
  const status = $("#accountStatus");
  if (!profile) return;
  const label = profile.role === "admin"
    ? "Site admin"
    : (profile.trial_active ? "20-day free trial" : (profile.membership_active ? "Membership active" : "Membership inactive"));
  const accessUntil = profile.trial_active ? profile.trial_expires_at : profile.membership_expires_at;
  const expiry = accessUntil
    ? " · access through " + new Intl.DateTimeFormat("en-UG", { dateStyle: "medium" }).format(new Date(accessUntil))
    : "";
  status.textContent = label + expiry + " · " + profile.email;
}
function showApp(nextProfile) {
  profile = nextProfile;
  authPanel.classList.add("hidden");
  appShell.classList.remove("hidden");
  $("#welcomeHeading").textContent = "Welcome to Mabina Nation";
  $("#accountEmail").textContent = profile.email || "";
  $("#adminNav").classList.toggle("hidden", !["admin", "moderator"].includes(profile.role));
  $("#publishedVideosPanel").classList.toggle("hidden", profile.role !== "admin");
  updateAccountStatus();
  renderUploadGate();
  switchView(activeView);
}
function switchView(name) {
  if (!profile) return;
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
  try {
    showApp(await request("/auth/me"));
    const rawPending = sessionStorage.getItem("mn_pending_payment");
    if (rawPending) {
      try { pendingPayment = JSON.parse(rawPending); renderPendingPayment(); }
      catch { sessionStorage.removeItem("mn_pending_payment"); }
    }
  } catch (error) {
    if ([401, 403, 404].includes(error.status)) {
      sessionStorage.removeItem("mn_token");
      showAuth();
    } else {
      showAuth();
      setAuthMessage("Your account service is temporarily unavailable. Refresh to try again.");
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
function membershipIsActive() {
  return Boolean(profile && (profile.role === "admin" || profile.membership_active));
}
async function createVideoThumbnail(source, requestedTime = null, onDuration = null) {
  const isBlob = source instanceof Blob;
  const sourceUrl = isBlob ? URL.createObjectURL(source) : source;
  const video = document.createElement("video");
  video.crossOrigin = isBlob ? "" : "anonymous";
  video.muted = true;
  video.playsInline = true;
  video.preload = "auto";
  try {
    await new Promise((resolve, reject) => {
      video.addEventListener("loadedmetadata", resolve, { once: true });
      video.addEventListener("error", () => reject(new Error("thumbnail_generation_failed")), { once: true });
      video.src = sourceUrl;
      video.load();
    });
    if (!video.videoWidth || !video.videoHeight) throw new Error("thumbnail_generation_failed");
    if (typeof onDuration === "function") onDuration(video.duration);

    let seekTime = requestedTime === null || requestedTime === undefined ? Number.NaN : Number(requestedTime);
    if (!Number.isFinite(seekTime)) {
      seekTime = Number.isFinite(video.duration) && video.duration > 0.5
        ? Math.min(video.duration - 0.1, Math.min(1.5, video.duration * 0.15))
        : 0;
    }
    if (Number.isFinite(video.duration)) seekTime = Math.max(0, Math.min(seekTime, Math.max(0, video.duration - 0.1)));
    if (seekTime > 0.05) {
      await new Promise((resolve, reject) => {
        video.addEventListener("seeked", resolve, { once: true });
        video.addEventListener("error", () => reject(new Error("thumbnail_generation_failed")), { once: true });
        video.currentTime = seekTime;
      });
    }
    if (video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA) {
      await new Promise((resolve, reject) => {
        video.addEventListener("loadeddata", resolve, { once: true });
        video.addEventListener("error", () => reject(new Error("thumbnail_generation_failed")), { once: true });
      });
    }

    const scale = Math.min(1, 640 / Math.max(video.videoWidth, video.videoHeight));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(2, Math.floor(video.videoWidth * scale / 2) * 2);
    canvas.height = Math.max(2, Math.floor(video.videoHeight * scale / 2) * 2);
    const context = canvas.getContext("2d");
    if (!context) throw new Error("thumbnail_generation_failed");
    context.fillStyle = "#111";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(video, 0, 0, canvas.width, canvas.height);
    const thumbnail = await new Promise(resolve => canvas.toBlob(resolve, "image/jpeg", 0.78));
    if (!thumbnail || !thumbnail.size || thumbnail.size > 1024 * 1024) {
      throw new Error("thumbnail_generation_failed");
    }
    return thumbnail;
  } catch {
    throw new Error("thumbnail_generation_failed");
  } finally {
    video.pause();
    video.removeAttribute("src");
    video.load();
    if (isBlob) URL.revokeObjectURL(sourceUrl);
  }
}

function watchVideoOptimization(videoId) {
  const startedAt = Date.now();
  const poll = async () => {
    if (Date.now() - startedAt > 20 * 60 * 1000) return;
    try {
      const result = await request("/videos/" + encodeURIComponent(videoId) + "/optimization");
      if (result.status === "ready") {
        $("#uploadMessage").textContent = "Faster playback versions are ready. The player can now match video quality to viewers’ connections.";
        return;
      }
      if (result.status === "failed") {
        $("#uploadMessage").textContent = "The original video is available. Automatic playback optimization could not be completed.";
        return;
      }
      if (result.status === "pending" || result.status === "processing" || result.status === "waiting_for_upload") {
        $("#uploadMessage").textContent = "Upload received. Preparing faster playback versions in the background; you can keep using the site.";
      }
      window.setTimeout(poll, 15000);
    } catch {
      // The optimization worker also resumes from its saved queue after the next request or restart.
    }
  };
  window.setTimeout(poll, 12000);
}

function formatPlaybackTime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "0:00";
  const total = Math.floor(seconds);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const remaining = total % 60;
  return hours
    ? hours + ":" + String(minutes).padStart(2, "0") + ":" + String(remaining).padStart(2, "0")
    : minutes + ":" + String(remaining).padStart(2, "0");
}

function clearCoverPreview() {
  coverPreviewToken++;
  if (coverPreviewTimer) {
    window.clearTimeout(coverPreviewTimer);
    coverPreviewTimer = 0;
  }
  if (coverPreviewObjectUrl) {
    URL.revokeObjectURL(coverPreviewObjectUrl);
    coverPreviewObjectUrl = "";
  }
  const picker = $("#coverPicker");
  if (picker) picker.classList.add("hidden");
  const range = $("#coverTime");
  if (range) range.disabled = true;
}

async function refreshCoverPreview(file, requestedTime = null) {
  const token = ++coverPreviewToken;
  const picker = $("#coverPicker");
  const image = $("#coverPreview");
  const range = $("#coverTime");
  const message = $("#coverMessage");
  picker.classList.remove("hidden");
  range.disabled = true;
  message.textContent = "Creating cover photo preview…";
  message.classList.add("visible");
  if (coverPreviewObjectUrl) {
    URL.revokeObjectURL(coverPreviewObjectUrl);
    coverPreviewObjectUrl = "";
  }
  try {
    const thumbnail = await createVideoThumbnail(file, requestedTime, duration => {
      if (token !== coverPreviewToken || requestedTime !== null) return;
      const safeDuration = Number.isFinite(duration) ? Math.max(0, duration) : 0;
      range.max = String(Math.max(0.1, safeDuration));
      range.step = safeDuration > 60 ? "0.5" : "0.1";
      const firstFrame = safeDuration > 0.5
        ? Math.min(safeDuration - 0.1, Math.min(1.5, safeDuration * 0.15))
        : 0;
      range.value = String(firstFrame);
      range.style.setProperty("--volume-progress", (range.value / Number(range.max) * 100) + "%");
      $("#coverTimeLabel").textContent = formatPlaybackTime(firstFrame);
    });
    if (token !== coverPreviewToken) return;
    coverPreviewObjectUrl = URL.createObjectURL(thumbnail);
    image.src = coverPreviewObjectUrl;
    if (requestedTime !== null) $("#coverTimeLabel").textContent = formatPlaybackTime(requestedTime);
    range.disabled = false;
    message.textContent = "This frame will be used as the video cover photo.";
  } catch {
    if (token !== coverPreviewToken) return;
    range.disabled = true;
    message.textContent = "A frame could not be read from this file. Try an MP4 or WebM video.";
  }
}

function handleVideoFileSelection() {
  const file = $("#videoFile").files[0];
  if (!file) {
    clearCoverPreview();
    return;
  }
  refreshCoverPreview(file);
}

function scheduleCoverFramePreview() {
  const file = $("#videoFile").files[0];
  if (!file) return;
  $("#coverTimeLabel").textContent = formatPlaybackTime(Number($("#coverTime").value));
  $("#coverTime").style.setProperty("--volume-progress", (Number($("#coverTime").value) / (Number($("#coverTime").max) || 1) * 100) + "%");
  if (coverPreviewTimer) window.clearTimeout(coverPreviewTimer);
  coverPreviewTimer = window.setTimeout(() => {
    coverPreviewTimer = 0;
    refreshCoverPreview(file, Number($("#coverTime").value));
  }, 180);
}

function showVideoPreviewPlaceholder(preview) {
  const placeholder = document.createElement("div");
  placeholder.className = "video-thumbnail-placeholder";
  placeholder.setAttribute("aria-hidden", "true");
  const icon = document.createElement("span");
  icon.textContent = "▶";
  placeholder.appendChild(icon);
  preview.replaceChildren(placeholder);
}

async function loadLegacyVideoThumbnail(video, preview) {
  try {
    const stream = await request("/videos/" + encodeURIComponent(video.id) + "/stream");
    const blob = await createVideoThumbnail(stream.url);
    if (!preview.isConnected) return;
    const objectUrl = URL.createObjectURL(blob);
    const image = document.createElement("img");
    image.className = "video-thumbnail-image";
    image.alt = "Thumbnail preview of " + video.title;
    image.loading = "lazy";
    image.decoding = "async";
    image.src = objectUrl;
    preview.dataset.objectUrl = objectUrl;
    preview.replaceChildren(image);
  } catch {
    // Older videos may not have a stored thumbnail or stream access for this viewer.
  }
}

async function loadVideos() {
  const list = $("#videoList");
  if (!profile) return;
  if (videoPreviewObserver) {
    videoPreviewObserver.disconnect();
    videoPreviewObserver = null;
  }
  list.querySelectorAll(".video-thumbnail-preview[data-object-url]").forEach(preview => {
    URL.revokeObjectURL(preview.dataset.objectUrl);
  });
  emptyState(list, "Loading stories…");
  try {
    videoCatalog = await request("/videos");
    if (!videoCatalog.length) return emptyState(list, "No approved videos yet. Sign in later to see new uploads after review.");
    list.replaceChildren();
    if ("IntersectionObserver" in window) {
      videoPreviewObserver = new IntersectionObserver(entries => {
        entries.forEach(entry => {
          if (!entry.isIntersecting) return;
          videoPreviewObserver.unobserve(entry.target);
          const video = videoCatalog.find(item => item.id === entry.target.dataset.videoId);
          if (video) loadLegacyVideoThumbnail(video, entry.target);
        });
      }, { rootMargin: "180px" });
    }
    videoCatalog.forEach(video => {
      const card = document.createElement("article");
      card.className = "video-card";
      const preview = document.createElement("div");
      preview.className = "video-thumbnail-preview";
      if (video.thumbnail_url) {
        const image = document.createElement("img");
        image.className = "video-thumbnail-image";
        image.alt = "Thumbnail preview of " + video.title;
        image.loading = "lazy";
        image.decoding = "async";
        image.src = video.thumbnail_url;
        image.addEventListener("error", () => showVideoPreviewPlaceholder(preview), { once: true });
        preview.appendChild(image);
      } else {
        showVideoPreviewPlaceholder(preview);
        if (profile.trial_active || video.purchased) {
          preview.dataset.videoId = video.id;
          if (videoPreviewObserver) videoPreviewObserver.observe(preview);
          else loadLegacyVideoThumbnail(video, preview);
        }
      }

      const content = document.createElement("div");
      content.className = "video-card-content";
      const heading = document.createElement("h3");
      heading.textContent = video.title;
      const details = document.createElement("p");
      details.className = "muted";
      const creatorLabel = video.is_admin_video ? "Mabina Nation video" : "Community creator";
      details.textContent = creatorLabel + " · " + (Number(video.price_ugx) === 0 ? "Free" : formatUgx(video.price_ugx));
      const actions = document.createElement("div");
      actions.className = "button-row";
      let label;
      if (profile.trial_active && !video.purchased) label = "Watch free during trial";
      else if (!membershipIsActive()) label = "Membership required";
      else if (video.purchased) label = "Watch";
      else if (Number(video.price_ugx) === 0) label = "Get access";
      else label = membership && membership.payments_enabled ? "Buy video" : "Checkout unavailable";
      const watch = makeButton(label, "primary-button compact", () => openVideo(video));
      if (!membershipIsActive() || (!video.purchased && Number(video.price_ugx) > 0 && membership && !membership.payments_enabled)) {
        watch.classList.add("disabled-button");
      }
      actions.appendChild(watch);
      const report = makeButton("Report", "text-button", async () => {
        const reason = window.prompt("Tell the moderation team why you are reporting this video.");
        if (!reason || !reason.trim()) return;
        try {
          await request("/reports", { method: "POST", body: JSON.stringify({ videoId: video.id, reason: reason.trim() }) });
          setAppMessage("Your report was sent to the moderation team.", "success");
          await loadVideos();
        } catch (error) { setAppMessage(friendlyError(error), "warning"); }
      });
      actions.appendChild(report);
      content.append(heading, details, actions);
      card.append(preview, content);
      list.appendChild(card);
    });
  } catch (error) {
    emptyState(list, friendlyError(error));
  }
}

function browserMp4RecordingType() {
  if (!window.MediaRecorder || typeof MediaRecorder.isTypeSupported !== "function") return "";
  return ["video/mp4;codecs=avc1.42E01E,mp4a.40.2", "video/mp4"]
    .find(type => MediaRecorder.isTypeSupported(type)) || "";
}

async function downloadWatermarkedVideo(player, videoTitle, label, button, message, quality) {
  const videoCapture = player.captureStream || player.mozCaptureStream;
  if (!window.MediaRecorder || !HTMLCanvasElement.prototype.captureStream || !videoCapture) {
    throw new Error("watermarked_download_unavailable");
  }
  if (player.readyState < HTMLMediaElement.HAVE_METADATA) {
    await new Promise((resolve, reject) => {
      player.addEventListener("loadedmetadata", resolve, { once: true });
      player.addEventListener("error", () => reject(new Error("watermarked_download_unavailable")), { once: true });
    });
  }
  const mimeType = browserMp4RecordingType();
  if (!mimeType) throw new Error("mp4_download_unavailable");

  const sourceWidth = player.videoWidth;
  const sourceHeight = player.videoHeight;
  if (!sourceWidth || !sourceHeight) throw new Error("watermarked_download_unavailable");
  const sourceMaxEdge = Math.max(sourceWidth, sourceHeight);
  const scale = quality === "optimized" ? Math.min(1, 1280 / sourceMaxEdge) : 1;
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(2, Math.floor(sourceWidth * scale / 2) * 2);
  canvas.height = Math.max(2, Math.floor(sourceHeight * scale / 2) * 2);
  const context = canvas.getContext("2d");
  if (!context) throw new Error("watermarked_download_unavailable");

  const playbackStream = videoCapture.call(player);
  const outputStream = canvas.captureStream(30);
  const audioTracks = playbackStream.getAudioTracks().map(track => track.clone());
  audioTracks.forEach(track => outputStream.addTrack(track));
  const videoBitsPerSecond = quality === "optimized"
    ? 2_500_000
    : Math.min(40_000_000, Math.max(8_000_000, canvas.width * canvas.height * 4));
  const audioBitsPerSecond = quality === "optimized" ? 128_000 : 192_000;
  let recorder;
  try {
    recorder = new MediaRecorder(outputStream, { mimeType, videoBitsPerSecond, audioBitsPerSecond });
  } catch {
    outputStream.getTracks().forEach(track => track.stop());
    playbackStream.getTracks().forEach(track => track.stop());
    throw new Error("mp4_download_unavailable");
  }
  const recordedType = recorder.mimeType || mimeType;
  if (!recordedType.toLowerCase().includes("video/mp4")) {
    outputStream.getTracks().forEach(track => track.stop());
    playbackStream.getTracks().forEach(track => track.stop());
    throw new Error("mp4_download_unavailable");
  }

  const originalTime = player.currentTime;
  const wasPaused = player.paused;
  const wasMuted = player.muted;
  let animationFrame = 0;
  let stoppedByVideo = false;
  const chunks = [];
  const finished = new Promise((resolve, reject) => {
    recorder.ondataavailable = event => { if (event.data && event.data.size) chunks.push(event.data); };
    recorder.onerror = () => reject(new Error("watermarked_download_failed"));
    recorder.onstop = resolve;
  });

  const drawFrame = () => {
    context.drawImage(player, 0, 0, canvas.width, canvas.height);
    const fontSize = Math.max(12, Math.floor(canvas.width / 36));
    context.font = "700 " + fontSize + "px system-ui, sans-serif";
    context.textAlign = "right";
    const padding = Math.max(6, Math.floor(fontSize * 0.55));
    const availableTextWidth = Math.max(1, canvas.width - padding * 2);
    const textWidth = Math.min(context.measureText(label).width, availableTextWidth);
    const boxWidth = Math.min(canvas.width, textWidth + padding * 2);
    const boxHeight = fontSize + padding;
    const x = canvas.width - padding;
    const y = canvas.height - padding;
    context.fillStyle = "rgba(15, 18, 16, 0.68)";
    context.fillRect(Math.max(0, x - boxWidth), Math.max(0, y - boxHeight), boxWidth, boxHeight);
    context.fillStyle = "rgba(255, 255, 255, 0.92)";
    context.fillText(label, x - padding, y - Math.floor(padding * 0.55), availableTextWidth);
    animationFrame = requestAnimationFrame(drawFrame);
  };

  const onVideoEnded = () => {
    stoppedByVideo = true;
    if (recorder.state === "recording") recorder.stop();
  };
  player.addEventListener("ended", onVideoEnded, { once: true });
  button.textContent = quality === "optimized" ? "Creating optimized MP4…" : "Creating highest-resolution MP4…";
  message.textContent = "The watermarked MP4 is rendering in real time. Keep this page open until the download starts.";
  message.classList.add("visible");

  try {
    player.pause();
    if (player.currentTime > 0 || player.ended) {
      player.currentTime = 0;
      await new Promise((resolve, reject) => {
        player.addEventListener("seeked", resolve, { once: true });
        player.addEventListener("error", () => reject(new Error("watermarked_download_failed")), { once: true });
      });
    }
    player.muted = false;
    drawFrame();
    recorder.start(1000);
    await player.play();
    await finished;
    const blob = new Blob(chunks, { type: recordedType });
    if (!blob.size) throw new Error("watermarked_download_failed");
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    const baseName = videoTitle.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || "mabina-video";
    const qualitySuffix = quality === "optimized" ? "optimized" : "highest-resolution";
    anchor.href = url;
    anchor.download = baseName + "-mabina-" + qualitySuffix + "-watermark.mp4";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
    message.textContent = quality === "optimized"
      ? "Optimized, watermarked MP4 download is ready."
      : "Highest-resolution, watermarked MP4 download is ready.";
  } finally {
    player.removeEventListener("ended", onVideoEnded);
    if (animationFrame) cancelAnimationFrame(animationFrame);
    if (recorder.state !== "inactive") recorder.stop();
    outputStream.getTracks().forEach(track => track.stop());
    playbackStream.getTracks().forEach(track => track.stop());
    player.pause();
    player.muted = wasMuted;
    try {
      if (Number.isFinite(originalTime) && originalTime < player.duration) {
        player.currentTime = originalTime;
      }
    } catch {}
    if (!wasPaused && !stoppedByVideo) player.play().catch(() => {});
    button.textContent = quality === "optimized" ? "Download optimized MP4" : "Download highest-resolution MP4";
  }
}

const PLAYER_ICONS = {
  play: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5v14l11-7z" fill="currentColor"/></svg>',
  pause: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 5h4v14H6zM14 5h4v14h-4z" fill="currentColor"/></svg>',
  volume: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 9v6h4l5 4V5L8 9H4z" fill="currentColor"/><path d="M16 9a5 5 0 0 1 0 6m2-9a9 9 0 0 1 0 12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  muted: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 9v6h4l5 4V5L8 9H4z" fill="currentColor"/><path d="m16 9 5 6m0-6-5 6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  fullscreen: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 3H3v5m0-5 7 7m6-7h5v5m0-5-7 7M3 16v5h5m-5 0 7-7m11 2v5h-5m5 0-7-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>'
};

function makePlayerIconButton(label, iconName, handler, extraClass = "") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "player-icon-button" + (extraClass ? " " + extraClass : "");
  button.setAttribute("aria-label", label);
  button.title = label;
  button.innerHTML = PLAYER_ICONS[iconName];
  button.addEventListener("click", handler);
  return button;
}

function setPlayerIconButton(button, label, iconName) {
  button.setAttribute("aria-label", label);
  button.title = label;
  button.innerHTML = PLAYER_ICONS[iconName];
}

async function playVideo(video) {
  try {
    if (videoNetworkCleanup) { videoNetworkCleanup(); videoNetworkCleanup = null; }
    const stream = await request("/videos/" + encodeURIComponent(video.id) + "/stream");
    const area = $("#playerArea");
    area.replaceChildren();
    const title = document.createElement("h3");
    title.textContent = video.title;
    const stage = document.createElement("div");
    stage.className = "video-stage is-paused";
    const player = document.createElement("video");
    player.controls = false;
    player.controlsList = "nodownload noremoteplayback nofullscreen";
    player.disablePictureInPicture = true;
    player.crossOrigin = "anonymous";
    player.playsInline = true;
    player.preload = "metadata";
    player.setAttribute("aria-label", video.title);
    const sourceUrls = {
      fast: stream.fastUrl || "",
      balanced: stream.balancedUrl || "",
      original: stream.url
    };
    const connection = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    const chooseAutoQuality = () => {
      const effectiveType = connection && connection.effectiveType;
      const downlink = Number(connection && connection.downlink) || 0;
      if (connection && connection.saveData || ["slow-2g", "2g"].includes(effectiveType) || effectiveType === "3g" && downlink < 1.5 || downlink > 0 && downlink < 1.25) {
        if (sourceUrls.fast) return "fast";
      }
      if (effectiveType === "4g" && downlink >= 7) return "original";
      return sourceUrls.balanced ? "balanced" : sourceUrls.fast ? "fast" : "original";
    };
    let selectedQuality = "auto";
    let activeSourceName = chooseAutoQuality();
    let activeSourceUrl = sourceUrls[activeSourceName] || stream.url;
    let sourceSwitchId = 0;
    player.src = activeSourceUrl;

    const togglePlayback = () => {
      if (player.paused) player.play().catch(() => setAppMessage("This video could not be started. Tap play to try again.", "warning"));
      else player.pause();
    };
    const bigPlay = makePlayerIconButton("Play video", "play", togglePlayback, "player-big-play");
    const playButton = makePlayerIconButton("Play video", "play", togglePlayback, "player-play-toggle");
    const currentTime = document.createElement("span");
    currentTime.className = "player-time";
    currentTime.textContent = "0:00";
    const durationTime = document.createElement("span");
    durationTime.className = "player-time player-duration";
    durationTime.textContent = "0:00";
    const seek = document.createElement("input");
    seek.className = "player-seek";
    seek.type = "range";
    seek.min = "0";
    seek.max = "1000";
    seek.value = "0";
    seek.step = "1";
    seek.disabled = true;
    seek.setAttribute("aria-label", "Seek video");

    const controls = document.createElement("div");
    controls.className = "player-controls";
    controls.setAttribute("aria-label", "Video player controls");
    const seekRow = document.createElement("div");
    seekRow.className = "player-seek-row";
    seekRow.appendChild(seek);

    const controlRow = document.createElement("div");
    controlRow.className = "player-control-row";
    const timeGroup = document.createElement("div");
    timeGroup.className = "player-time-group";
    const separator = document.createElement("span");
    separator.className = "player-time-separator";
    separator.textContent = "/";
    timeGroup.append(currentTime, separator, durationTime);

    const muteButton = makePlayerIconButton("Mute video", "volume", () => {
      player.muted = !player.muted;
      if (!player.muted && player.volume === 0) player.volume = 0.7;
      updateVolumeControls();
    }, "player-mute-button");
    const qualitySelect = document.createElement("select");
    qualitySelect.className = "player-quality-select";
    qualitySelect.setAttribute("aria-label", "Playback quality");
    const qualityOptions = [["auto", "Auto"], ["fast", "Fast · 480p"], ["balanced", "Balanced · 720p"], ["original", "Original"]];
    qualityOptions.forEach(([value, label]) => {
      if (value === "auto" || sourceUrls[value]) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = label;
        qualitySelect.appendChild(option);
      }
    });
    qualitySelect.value = "auto";
    const qualityGroup = document.createElement("div");
    qualityGroup.className = "player-quality-group";
    qualityGroup.appendChild(qualitySelect);

    const volume = document.createElement("input");
    volume.className = "player-volume";
    volume.type = "range";
    volume.min = "0";
    volume.max = "1";
    volume.step = "0.05";
    volume.value = String(player.volume);
    volume.setAttribute("aria-label", "Volume");

    const fullscreenButton = makePlayerIconButton("Full screen", "fullscreen", async () => {
      try {
        if (document.fullscreenElement === stage) await document.exitFullscreen();
        else if (stage.requestFullscreen) await stage.requestFullscreen();
        else if (typeof player.webkitEnterFullscreen === "function") player.webkitEnterFullscreen();
        else throw new Error("fullscreen_unavailable");
      } catch {
        setAppMessage("Full screen is not available in this browser.", "warning");
      }
    }, "player-fullscreen-button");
    const volumeGroup = document.createElement("div");
    volumeGroup.className = "player-volume-group";
    volumeGroup.append(muteButton, volume);
    controlRow.append(playButton, timeGroup, volumeGroup, qualityGroup, fullscreenButton);
    controls.append(seekRow, controlRow);

    const updatePlaybackControls = () => {
      const isPaused = player.paused || player.ended;
      stage.classList.toggle("is-paused", isPaused);
      setPlayerIconButton(playButton, isPaused ? "Play video" : "Pause video", isPaused ? "play" : "pause");
      setPlayerIconButton(bigPlay, "Play video", "play");
      const duration = Number.isFinite(player.duration) ? player.duration : 0;
      const position = Number.isFinite(player.currentTime) ? player.currentTime : 0;
      currentTime.textContent = formatPlaybackTime(position);
      durationTime.textContent = formatPlaybackTime(duration);
      seek.disabled = !duration;
      const progress = duration ? Math.max(0, Math.min(100, position / duration * 100)) : 0;
      if (!seek.matches(":active")) seek.value = String(Math.round(progress * 10));
      seek.style.setProperty("--seek-progress", progress + "%");
    };
    function updateVolumeControls() {
      const isMuted = player.muted || player.volume === 0;
      setPlayerIconButton(muteButton, isMuted ? "Unmute video" : "Mute video", isMuted ? "muted" : "volume");
      volume.value = String(player.muted ? 0 : player.volume);
      volume.style.setProperty("--volume-progress", (Number(volume.value) * 100) + "%");
    }
    player.addEventListener("play", updatePlaybackControls);
    player.addEventListener("pause", updatePlaybackControls);
    player.addEventListener("ended", updatePlaybackControls);
    player.addEventListener("timeupdate", updatePlaybackControls);
    player.addEventListener("loadedmetadata", updatePlaybackControls);
    player.addEventListener("durationchange", updatePlaybackControls);
    player.addEventListener("volumechange", updateVolumeControls);
    function switchPlaybackSource(name) {
      const url = sourceUrls[name];
      if (!url) return Promise.resolve();
      if (url === activeSourceUrl) {
        activeSourceName = name;
        return Promise.resolve();
      }
      const restoreTime = Number.isFinite(player.currentTime) ? player.currentTime : 0;
      const resume = !player.paused;
      const switchId = ++sourceSwitchId;
      return new Promise(resolve => {
        const finish = () => {
          if (switchId === sourceSwitchId) {
            const duration = Number.isFinite(player.duration) ? player.duration : 0;
            if (duration) player.currentTime = Math.min(restoreTime, Math.max(0, duration - 0.1));
            if (resume) player.play().catch(() => {});
          }
          resolve();
        };
        player.addEventListener("loadedmetadata", finish, { once: true });
        player.addEventListener("error", finish, { once: true });
        player.pause();
        activeSourceName = name;
        activeSourceUrl = url;
        player.src = url;
        player.load();
      });
    }
    qualitySelect.addEventListener("change", () => {
      selectedQuality = qualitySelect.value;
      void switchPlaybackSource(selectedQuality === "auto" ? chooseAutoQuality() : selectedQuality);
    });
    if (connection && typeof connection.addEventListener === "function") {
      const adaptToNetwork = () => {
        if (selectedQuality === "auto") void switchPlaybackSource(chooseAutoQuality());
      };
      connection.addEventListener("change", adaptToNetwork);
      videoNetworkCleanup = () => connection.removeEventListener("change", adaptToNetwork);
    }
    player.addEventListener("waiting", () => {
      if (selectedQuality !== "auto" || player.currentTime < 1) return;
      const fallback = activeSourceName === "original"
        ? (sourceUrls.balanced ? "balanced" : "fast")
        : "fast";
      if (sourceUrls[fallback] && fallback !== activeSourceName) void switchPlaybackSource(fallback);
    });
    player.addEventListener("contextmenu", event => event.preventDefault());
    player.addEventListener("click", togglePlayback);
    seek.addEventListener("input", () => {
      const duration = Number.isFinite(player.duration) ? player.duration : 0;
      if (duration) {
        player.currentTime = duration * Number(seek.value) / 1000;
        currentTime.textContent = formatPlaybackTime(player.currentTime);
        seek.style.setProperty("--seek-progress", seek.value / 10 + "%");
      }
    });
    volume.addEventListener("input", () => {
      player.volume = Number(volume.value);
      player.muted = player.volume === 0;
      updateVolumeControls();
    });
    stage.addEventListener("dblclick", event => {
      if (event.target === player) fullscreenButton.click();
    });
    stage.addEventListener("fullscreenchange", () => {
      const isFullscreen = document.fullscreenElement === stage;
      fullscreenButton.setAttribute("aria-label", isFullscreen ? "Exit full screen" : "Full screen");
      fullscreenButton.title = isFullscreen ? "Exit full screen" : "Full screen";
    });
    updatePlaybackControls();
    updateVolumeControls();
    stage.append(player, bigPlay, controls);

    const actions = document.createElement("div");
    actions.className = "button-row video-actions";
    const downloadButtons = [];
    let downloadInProgress = false;
    const startWatermarkedDownload = quality => async event => {
      if (downloadInProgress) return;
      downloadInProgress = true;
      const button = event.currentTarget;
      downloadButtons.forEach(item => { item.disabled = true; });
      const message = $("#videoDownloadMessage");
      message.textContent = "";
      message.classList.remove("visible");
      try {
        const restoreQuality = selectedQuality === "auto" ? chooseAutoQuality() : selectedQuality;
        const downloadSource = quality === "highest" ? "original" : (sourceUrls.balanced ? "balanced" : "original");
        await switchPlaybackSource(downloadSource);
        try {
          await downloadWatermarkedVideo(
            player,
            video.title,
            "https://mabina-nation-cmos.onrender.com/",
            button,
            message,
            quality
          );
        } finally {
          await switchPlaybackSource(restoreQuality);
        }
      } catch (error) {
        message.textContent = error.message === "mp4_download_unavailable"
          ? "This browser cannot create MP4 downloads. Try a current browser with MP4 recording support."
          : error.message === "watermarked_download_unavailable"
            ? "Watermarked MP4 downloads are not supported by this browser."
            : "The watermarked MP4 could not be created. High-resolution exports may exceed this device’s available memory.";
        message.classList.add("visible");
      } finally {
        downloadInProgress = false;
        downloadButtons.forEach(item => { item.disabled = false; });
      }
    };
    const downloadOptimized = makeButton("Download optimized MP4", "secondary-button compact", startWatermarkedDownload("optimized"));
    const downloadHighest = makeButton("Download highest-resolution MP4", "secondary-button compact", startWatermarkedDownload("highest"));
    downloadButtons.push(downloadOptimized, downloadHighest);
    actions.append(downloadOptimized, downloadHighest);
    const downloadMessage = document.createElement("p");
    downloadMessage.id = "videoDownloadMessage";
    downloadMessage.className = "message";
    downloadMessage.setAttribute("role", "status");
    downloadMessage.setAttribute("aria-live", "polite");
    area.append(title, stage, actions, downloadMessage);
    area.classList.remove("hidden");
    area.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    setAppMessage(friendlyError(error), "warning");
    if (error.message === "membership_required") switchView("wallet");
  }
}
async function openVideo(video) {
  if (!membershipIsActive()) {
    setAppMessage("Your free trial has ended. Activate the UGX 10,000 monthly membership to watch videos.", "warning");
    switchView("wallet");
    return;
  }
  if (profile.trial_active) return playVideo(video);
  if (video.purchased) return playVideo(video);
  const price = Number(video.price_ugx);
  if (price > 0) {
    if (!membership || !membership.payments_enabled) {
      setAppMessage("MTN checkout is not configured yet, so no video charge can be made.", "warning");
      switchView("wallet");
      return;
    }
    const phoneNumber = window.prompt("Enter the MTN Uganda number to charge for " + formatUgx(price) + ". Use 07… or +256… .");
    if (!phoneNumber) return;
    try {
      const result = await request("/videos/" + encodeURIComponent(video.id) + "/purchase", {
        method: "POST",
        body: JSON.stringify({ phoneNumber: phoneNumber.trim() })
      });
      if (result.alreadyOwned) {
        video.purchased = true;
        return playVideo(video);
      }
      if (result.paymentId) {
        savePendingPayment({
          id: result.paymentId,
          kind: "video_purchase",
          videoId: video.id,
          title: video.title,
          amount: price
        });
        setWalletMessage("Approve the payment request on your phone, then check its status here.");
        switchView("wallet");
        return;
      }
      video.purchased = true;
      return playVideo(video);
    } catch (error) {
      setAppMessage(friendlyError(error), "warning");
      if (error.message === "payments_not_configured") switchView("wallet");
    }
    return;
  }
  try {
    await request("/videos/" + encodeURIComponent(video.id) + "/purchase", {
      method: "POST",
      body: JSON.stringify({})
    });
    video.purchased = true;
    await playVideo(video);
    await loadVideos();
  } catch (error) { setAppMessage(friendlyError(error), "warning"); }
}
async function loadWallet() {
  if (!profile) return;
  try {
    const [wallet, member] = await Promise.all([request("/wallet"), request("/membership")]);
    membership = member;
    profile.membership_active = member.active;
    profile.membership_expires_at = member.expires_at;
    profile.trial_active = member.trial_active;
    profile.trial_expires_at = member.trial_expires_at;
    $("#walletBalance").textContent = formatUgx(wallet.balance_ugx);
    $("#membershipPrice").textContent = formatUgx(member.monthly_price_ugx) + " / 30 days after trial";
    $("#membershipStatus").textContent = member.trial_active
      ? "Free trial active until " + new Intl.DateTimeFormat("en-UG", { dateStyle: "medium" }).format(new Date(member.trial_expires_at)) + ". Upload and watch approved videos at no charge."
      : (profile.role === "admin"
        ? "Site admin membership is included."
        : (member.paid_active
          ? "Paid membership is active through " + new Intl.DateTimeFormat("en-UG", { dateStyle: "medium" }).format(new Date(member.expires_at)) + "."
          : "Free trial ended. Activate membership to upload and watch."));
    const notice = $("#paymentNotice");
    notice.classList.toggle("hidden", Boolean(member.payments_enabled));
    const button = $("#membershipButton");
    button.disabled = profile.role === "admin" || member.trial_active || !member.payments_enabled;
    button.textContent = profile.role === "admin"
      ? "Membership included for site admin"
      : (member.trial_active
        ? "Free trial active"
        : (member.payments_enabled
          ? (member.paid_active ? "Renew membership · " + formatUgx(member.monthly_price_ugx) : "Activate membership · " + formatUgx(member.monthly_price_ugx))
          : "Checkout unavailable"));
    updateAccountStatus();
    renderUploadGate();
    renderPendingPayment();
    if (activeView === "watch") await loadVideos();
  } catch (error) {
    setWalletMessage(friendlyError(error), "warning");
  }
}
function savePendingPayment(data) {
  pendingPayment = data;
  sessionStorage.setItem("mn_pending_payment", JSON.stringify(data));
  renderPendingPayment();
}
function renderPendingPayment() {
  const panel = $("#pendingPayment");
  if (!pendingPayment) {
    panel.classList.add("hidden");
    return;
  }
  const item = pendingPayment;
  $("#pendingPaymentText").textContent = item.kind === "membership"
    ? "UGX 10,000 monthly membership · approve the MTN request on your phone."
    : formatUgx(item.amount) + " for “" + item.title + "” · approve the MTN request on your phone.";
  panel.classList.remove("hidden");
}
async function beginMembershipCheckout() {
  if (profile.role === "admin") return;
  if (membership && membership.trial_active) {
    setWalletMessage("Your 20-day free trial is active. No payment is needed yet.");
    return;
  }
  if (!membership || !membership.payments_enabled) {
    setWalletMessage("MTN MoMo is not configured. No payment was taken.", "warning");
    return;
  }
  const phoneNumber = $("#membershipPhone").value.trim();
  if (!phoneNumber) {
    $("#membershipPhone").focus();
    setWalletMessage("Enter the MTN Uganda phone number to use for this payment.", "warning");
    return;
  }
  const button = $("#membershipButton");
  button.disabled = true;
  try {
    const result = await request("/membership/checkout", {
      method: "POST",
      body: JSON.stringify({ phoneNumber })
    });
    if (result.paymentId) {
      savePendingPayment({ id: result.paymentId, kind: "membership" });
      setWalletMessage("Approve the MTN request on your phone, then check its status here.");
    } else if (result.active) {
      setWalletMessage("Membership is active.", "success");
      await refreshProfile();
    }
  } catch (error) {
    setWalletMessage(friendlyError(error), "warning");
  } finally {
    button.disabled = !(membership && membership.payments_enabled);
  }
}
async function checkPaymentStatus() {
  if (!pendingPayment) return;
  const button = $("#checkPaymentButton");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const result = await request("/payments/" + encodeURIComponent(pendingPayment.id) + "/status");
    if (result.status === "PENDING") {
      setWalletMessage("Payment is still waiting for MTN confirmation. Approve the request on your phone, then check again.");
      return;
    }
    if (result.status === "FAILED") {
      setWalletMessage("MTN did not confirm this payment. Nothing was credited. You can try again.", "warning");
      pendingPayment = null;
      sessionStorage.removeItem("mn_pending_payment");
      renderPendingPayment();
      await loadWallet();
      return;
    }
    if (result.status === "SUCCESSFUL") {
      const completed = pendingPayment;
      pendingPayment = null;
      sessionStorage.removeItem("mn_pending_payment");
      renderPendingPayment();
      if (completed.kind === "membership") {
        await refreshProfile();
        setWalletMessage("Payment confirmed. Your membership is active for 30 days.", "success");
      } else {
        await loadVideos();
        const video = videoCatalog.find(item => item.id === completed.videoId);
        setWalletMessage("Payment confirmed. Your video is ready to watch.", "success");
        if (video) {
          video.purchased = true;
          switchView("watch");
          await playVideo(video);
        }
      }
      await loadWallet();
      return;
    }
  } catch (error) {
    setWalletMessage(friendlyError(error), "warning");
  } finally {
    button.disabled = !pendingPayment;
    button.textContent = "Check payment status";
  }
}
async function refreshProfile() {
  profile = await request("/auth/me");
  updateAccountStatus();
  renderUploadGate();
  if (activeView === "watch") await loadVideos();
}
function renderUploadGate() {
  const gate = $("#uploadGate");
  const form = $("#uploadForm");
  const active = membershipIsActive();
  gate.replaceChildren();
  const p = document.createElement("p");
  p.className = "status-copy";
  if (active) {
    p.textContent = profile.role === "admin"
      ? "Site admin access is active. Admin videos are priced at UGX 20,000 each. Uploads stay private until approved."
      : (profile.trial_active
        ? "Your 20-day free trial is active. Upload videos and watch all approved videos at no charge until the trial ends."
        : "Your paid membership is active. Submit a video for review; set your own price or make it free.");
  } else {
    p.textContent = "Your 20-day free trial has ended. The upload form is ready below; activate the UGX 10,000 membership from Membership & wallet to continue.";
    const actions = document.createElement("div");
    actions.className = "button-row";
    actions.appendChild(makeButton("Open Membership & wallet", "primary-button compact", () => switchView("wallet")));
    gate.append(p, actions);
  }
  if (active) gate.appendChild(p);
  form.classList.toggle("is-disabled", !active);
  $$("input,button", form).forEach(control => {
    if (control.id !== "uploadMessage") control.disabled = !active;
  });
  if (profile.role === "admin") {
    $("#videoPrice").value = "20000";
    $("#videoPrice").readOnly = true;
    $("#videoPriceNote").textContent = "Admin videos are fixed at UGX 20,000 each.";
  } else {
    $("#videoPrice").readOnly = false;
    if (!$("#videoPrice").value || $("#videoPrice").value === "20000") $("#videoPrice").value = "0";
    $("#videoPriceNote").textContent = "Set your price for this video. Free videos are allowed.";
  }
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
  const remove = makeButton("Remove person", "text-button", () => wrapper.remove());
  wrapper.appendChild(remove);
  $("#modelsWrap").appendChild(wrapper);
}
async function putFile(url, file, headers) {
  const response = await fetch(url, { method: "PUT", headers: headers || {}, body: file });
  if (!response.ok) throw new Error("file_upload_failed");
}
async function uploadVideo(event) {
  event.preventDefault();
  if (!membershipIsActive()) {
    setAppMessage("Activate your monthly membership before uploading.", "warning");
    switchView("wallet");
    return;
  }
  const button = $("#uploadButton");
  const message = $("#uploadMessage");
  message.textContent = "";
  message.classList.remove("visible");
  const videoFile = $("#videoFile").files[0];
  const rows = $$(".model-row", $("#modelsWrap"));
  if (!videoFile) {
    message.textContent = "Choose a video file.";
    message.classList.add("visible");
    return;
  }
  if (videoFile.size > 200 * 1024 * 1024) {
    message.textContent = "The video must be 200 MB or smaller.";
    message.classList.add("visible");
    return;
  }
  const models = [];
  for (const row of rows) {
    const name = $("[data-field=modelName]", row).value.trim();
    const idVerificationRef = $("[data-field=modelReference]", row).value.trim();
    const releaseFile = $("[data-field=releaseFile]", row).files[0];
    if (!name || !idVerificationRef || !releaseFile) {
      message.textContent = "Complete the name, reference, and signed release for each person you add.";
      message.classList.add("visible");
      return;
    }
    if (releaseFile.size > 10 * 1024 * 1024) {
      message.textContent = "Each signed release must be 10 MB or smaller.";
      message.classList.add("visible");
      return;
    }
    models.push({ name, idVerificationRef, releaseFileType: releaseFile.type, releaseFileSize: releaseFile.size, file: releaseFile });
  }

  button.disabled = true;
  try {
    button.textContent = "Creating video thumbnail…";
    const thumbnail = await createVideoThumbnail(videoFile, Number($("#coverTime").value));
    const payload = {
      title: $("#videoTitle").value.trim(),
      priceUgx: Number($("#videoPrice").value),
      acceptsContentRules: $("#contentRules").checked,
      fileType: videoFile.type,
      fileSize: videoFile.size,
      thumbnailSize: thumbnail.size,
      models: models.map(({ name, idVerificationRef, releaseFileType, releaseFileSize }) => ({ name, idVerificationRef, releaseFileType, releaseFileSize }))
    };
    button.textContent = "Preparing private uploads…";
    const signed = await request("/videos", { method: "POST", body: JSON.stringify(payload) });
    const transfers = [
      putFile(signed.uploadUrl, videoFile, signed.uploadHeaders),
      putFile(signed.thumbnailUploadUrl, thumbnail, signed.thumbnailUploadHeaders)
    ];
    signed.releaseUploads.forEach(item => {
      transfers.push(putFile(item.uploadUrl, models[item.modelIndex].file, item.uploadHeaders));
    });
    button.textContent = "Uploading video and preview…";
    await Promise.all(transfers);
    await request("/videos/" + encodeURIComponent(signed.id) + "/complete", { method: "POST", body: "{}" });
    $("#uploadForm").reset();
    clearCoverPreview();
    $("#modelsWrap").replaceChildren();
    message.textContent = "Upload received. The video is private and waiting for moderator review. Faster playback versions are being prepared.";
    message.classList.add("visible");
    watchVideoOptimization(signed.id);
    setAppMessage("Video submitted for moderator review.", "success");
  } catch (error) {
    message.textContent = error.message === "thumbnail_generation_failed"
      ? "A thumbnail could not be created from this video. Try an MP4 or WebM that plays in your browser."
      : error.message === "file_upload_failed"
        ? "The private video or thumbnail upload did not finish. Please start the upload again."
        : friendlyError(error);
    message.classList.add("visible");
  } finally {
    button.disabled = !membershipIsActive();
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
async function removePublishedVideo(row) {
  const retrying = row.status === "removed";
  const prompt = retrying
    ? "Retry deleting the stored files for “" + row.title + "”?"
    : "Permanently remove “" + row.title + "” and delete its video, cover photo, and consent-release files? Existing purchases will not be refunded automatically.";
  if (!window.confirm(prompt)) return;
  try {
    const result = await request("/mod/videos/" + encodeURIComponent(row.id), { method: "DELETE" });
    setAppMessage(result.cleanupPending
      ? "The video is hidden. Stored-file cleanup is still pending; use Retry deletion in Published videos."
      : "The video and its stored media were deleted from the site.", result.cleanupPending ? "warning" : "success");
    await Promise.all([loadAdmin(), loadVideos()]);
  } catch (error) {
    setAppMessage(friendlyError(error), "warning");
  }
}

async function loadAdmin() {
  if (!profile || !["admin", "moderator"].includes(profile.role)) return;
  const targets = [
    ["ageQueue", "/mod/age-queue"],
    ["creatorQueue", "/mod/creator-queue"],
    ["contentQueue", "/mod/content-queue"],
    ["reportQueue", "/mod/reports"]
  ];
  if (profile.role === "admin") targets.push(["publishedVideos", "/mod/published-videos"]);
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
      emptyState(container, id === "publishedVideos" ? "No approved videos to manage." : "Nothing waiting for review.");
      continue;
    }
    rows.forEach(row => {
      if (id === "publishedVideos") {
        const detail = row.status === "removed"
          ? "Removed from the site · stored-file cleanup pending"
          : "Approved · " + (row.optimization_status === "ready" ? "fast playback ready" : row.optimization_status === "processing" || row.optimization_status === "pending" ? "playback optimization in progress" : "original video available");
        const item = queueItem(row.title, detail);
        addDecisionButtons(item, [{
          label: row.status === "removed" ? "Retry deletion" : "Delete video",
          className: row.status === "removed" ? "secondary-button compact" : "danger-button compact",
          run: () => removePublishedVideo(row)
        }]);
        container.appendChild(item);
      } else if (id === "ageQueue") {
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
        const item = queueItem(row.title, "Status: " + row.status + " · " + formatUgx(row.price_ugx));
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
  sessionStorage.removeItem("mn_pending_payment");
  pendingPayment = null;
  setMode("login");
  showAuth();
});
authForm.addEventListener("submit", authenticate);
$$(".nav-button").forEach(button => button.addEventListener("click", () => switchView(button.dataset.view)));
$("#refreshVideos").addEventListener("click", loadVideos);
$("#refreshAdmin").addEventListener("click", loadAdmin);
$("#membershipButton").addEventListener("click", beginMembershipCheckout);
$("#checkPaymentButton").addEventListener("click", checkPaymentStatus);
$("#addModelButton").addEventListener("click", addModelRow);
$("#uploadForm").addEventListener("submit", uploadVideo);
$("#videoFile").addEventListener("change", handleVideoFileSelection);
$("#coverTime").addEventListener("input", scheduleCoverFramePreview);
$("#modelsWrap").replaceChildren();
restoreSession();