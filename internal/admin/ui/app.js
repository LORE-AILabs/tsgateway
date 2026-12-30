(() => {
  const proofKey = "tg_admin_session_proof";
  const reopenMessage = "トレイアイコンから「管理画面を開く」を実行してください。";
  const requests = new AbortController();
  const logoutRequests = new AbortController();
  let sessionProof = "";
  let csrfToken = "";
  let unlocked = false;
  let pollTimer;
  let statusGeneration = 0;
  let currentSnap = null;
  let tokenReadiness = { manage_approver: 0, shell_approver: 0, shell_exec: 0 };

  let savedShellCfg = null;
  let shellFormLoaded = false;
  let shellFormDirty = false;
  let lastShellVerification = null;
  let cachedTranscripts = [];
  let cachedAuditEvents = [];

  const $ = (id) => document.getElementById(id);

  function showToast(msg, kind = "info") {
    if (!unlocked) return;
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast " + kind;
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.add("hidden"), kind === "err" ? 5000 : 3500);
  }

  function clearCredentials() {
    sessionProof = "";
    csrfToken = "";
  }

  function forgetStoredProof() {
    try {
      sessionStorage.removeItem(proofKey);
    } catch {
      // Storage may be disabled by the browser.
    }
  }

  function lockConsole(message) {
    unlocked = false;
    clearInterval(pollTimer);
    requests.abort();
    currentSnap = null;
    tokenReadiness = { manage_approver: 0, shell_approver: 0, shell_exec: 0 };
    savedShellCfg = null;
    shellFormLoaded = false;
    shellFormDirty = false;
    lastShellVerification = null;
    cachedTranscripts = [];
    cachedAuditEvents = [];
    const panel = $("adminConsole");
    panel.inert = true;
    panel.classList.add("hidden");
    // Drop rendered results, editable values and token copy attributes together.
    panel.replaceChildren();
    const toast = $("toast");
    clearTimeout(toast._timer);
    toast.textContent = "";
    toast.classList.add("hidden");
    $("lockedStatus").textContent = message;
    $("lockedScreen").classList.remove("hidden");
    $("btnRetryLogout").classList.add("hidden");
  }

  async function send(path, options) {
    const resp = await fetch(path, {
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      ...options,
    });
    const data = resp.status === 204 ? null : await resp.json().catch(() => ({}));
    options.signal.throwIfAborted();
    if (!resp.ok) {
      if ((resp.status === 401 && data?.error === "admin_auth_required") ||
          (resp.status === 403 && data?.error === "admin_session_proof_required")) {
        forgetStoredProof();
        clearCredentials();
        lockConsole(reopenMessage);
      }
      throw new Error(data?.error || data?.detail || `HTTP ${resp.status}`);
    }
    return data;
  }

  async function api(path, method = "GET", body = null, signal = requests.signal) {
    signal.throwIfAborted();
    const headers = { "X-TG-Admin-Session": sessionProof };
    const opts = { method, headers, signal };
    if (method !== "GET") {
      statusGeneration++;
      headers["Content-Type"] = "application/json";
      headers["X-CSRF-Token"] = csrfToken;
      opts.body = JSON.stringify(body || {});
    }
    try {
      return await send(path, opts);
    } finally {
      // Also invalidate polls started while the mutation was in flight.
      if (method !== "GET") statusGeneration++;
    }
  }

  function reportError(err) {
    showToast(err.message, "err");
  }

  async function logout() {
    const retry = $("btnRetryLogout");
    if (retry.disabled || !sessionProof || !csrfToken) return;
    retry.disabled = true;
    forgetStoredProof();
    lockConsole("ログアウトしています…");
    try {
      await api("/api/logout", "POST", null, logoutRequests.signal);
      clearCredentials();
      $("lockedStatus").textContent = "ログアウトしました。 " + reopenMessage;
    } catch {
      if (sessionProof && !logoutRequests.signal.aborted) {
        $("lockedStatus").textContent = "ログアウトを確認できませんでした。再試行するか、トレイから開き直してください。";
        retry.classList.remove("hidden");
      }
    } finally {
      retry.disabled = false;
    }
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));
  }

  async function copyText(text, label = "コピーしました") {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label, "ok");
    } catch {
      if (!unlocked) return;
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(label, "ok");
    }
  }

  function fmtSec(sec) {
    if (!sec || sec <= 0) return "";
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${m}分${String(s).padStart(2, "0")}秒`;
  }

  function switchTab(tabName) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("active", active);
      b.ariaCurrent = active ? "page" : null;
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + tabName);
    });
    if (tabName === "shell") loadShellTab({ syncForm: !shellFormLoaded }).catch(reportError);
    if (tabName === "tokens") loadTokens().catch(reportError);
    if (tabName === "audit") loadAudit().catch(reportError);
  }

  function renderTokenReveal(containerId, title, note, plaintext) {
    const box = $(containerId);
    if (!box) return;
    box.classList.remove("hidden");
    box.innerHTML = `
      <div class="token-reveal-head">
        <div class="token-reveal-title">${esc(title)}</div>
        <button class="btn sm ghost" data-dismiss-reveal="${esc(containerId)}">閉じる</button>
      </div>
      <div class="token-reveal-note">${esc(note)}</div>
      <div class="token-copy-row">
        <input type="text" readonly class="mono" aria-label="${esc(title)}" value="${esc(plaintext)}">
        <button class="btn primary sm" data-copy-token="${esc(plaintext)}">トークンをコピー</button>
      </div>`;
  }

  function renderSnapshot(snap, readiness) {
    if (!snap) return;
    currentSnap = snap;
    if (readiness) {
      tokenReadiness = readiness;
    }

    const sh = snap.shell || {};
    if (sh.config) {
      savedShellCfg = sh.config;
    }
    const execReady = sh.has_exec_token || (tokenReadiness.shell_exec || 0) > 0;
    const shellAppReady = sh.has_approver_token || (tokenReadiness.shell_approver || 0) > 0;
    const manageAppReady = (tokenReadiness.manage_approver || 0) > 0;

    // Host metadata in sidebar
    const hi = snap.host_info || {};
    const ramGB = hi.ram_bytes ? `${Math.round(hi.ram_bytes / (1024 ** 3))} GB RAM` : "";
    const drv = hi.adrenalin_driver_version ? `Adrenalin ${hi.adrenalin_driver_version}` : "";
    $("hostMeta").textContent = [hi.os, ramGB, drv, `GW :${snap.gateway_port}`].filter(Boolean).join(" · ");

    // Global status dot
    const dot = $("globalDot");
    const stopping = sh.unconfirmed_stop_count > 0 || (!sh.enabled && sh.active_transfers > 0);
    if (sh.enabled || stopping || sh.load_error) {
      dot.className = "status-dot red";
      dot.title = stopping ? "/shell 停止未確認" : sh.load_error ? "shell.json エラー" : "/shell ON";
    } else if (snap.remote_config_enabled || snap.pending_manage_request || sh.pending_request) {
      dot.className = "status-dot amber";
      dot.title = snap.remote_config_enabled ? "/manage ON" : "承認待ち";
    } else {
      dot.className = "status-dot";
      dot.title = "/manage OFF · /shell OFF";
    }
    dot.ariaLabel = dot.title;

    // Sidebar badges
    const pendingTotal = (snap.pending_manage_request ? 1 : 0) + (sh.pending_request ? 1 : 0);
    const nbDash = $("navBadgeDashboard");
    if (pendingTotal > 0) {
      nbDash.textContent = `承認待 ${pendingTotal}`;
      nbDash.className = "nav-pill amber";
    } else {
      nbDash.className = "nav-pill hidden";
    }

    const nbShell = $("navBadgeShell");
    if (stopping) {
      nbShell.textContent = "停止未確認";
      nbShell.className = "nav-pill amber";
    } else if (sh.enabled) {
      nbShell.textContent = "ON";
      nbShell.className = "nav-pill red";
    } else if (sh.pending_request) {
      nbShell.textContent = "承認待";
      nbShell.className = "nav-pill amber";
    } else if (!sh.config?.enabled || !execReady) {
      nbShell.textContent = "要設定";
      nbShell.className = "nav-pill";
    } else {
      nbShell.textContent = "待機";
      nbShell.className = "nav-pill green";
    }

    const nbTokens = $("navBadgeTokens");
    if (sh.config?.enabled && !execReady) {
      nbTokens.textContent = "shell未発行";
      nbTokens.className = "nav-pill amber";
    } else {
      nbTokens.className = "nav-pill hidden";
    }

    // Persistent top red strip whenever /shell is ON (Layer 2 visibility across all tabs)
    const strip = $("shellLiveStrip");
    const sRunAs = sh.config?.run_as_user || "未設定";
    const sActiveTotal = (sh.active_exec_count || 0) + (sh.background_count || 0);
    if (sh.enabled) {
      strip.classList.remove("hidden");
      const by = sh.approved_by ? ` · 承認元: ${sh.approved_by} (ゲート全体・${approvalOrigin(sh.approval_source)})` : "";
      $("shellLiveText").textContent =
        `ローカル PC シェル (/shell) が稼働中 — 実行アカウント: ${sRunAs} · 実行中 ${sh.active_exec_count || 0} / 常駐 ${sh.background_count || 0}${by}`;
    } else {
      strip.classList.add("hidden");
    }

    // Global alerts strip
    const alerts = [];
    if (stopping) alerts.push(`/shell 停止未確認のジョブ ${sh.unconfirmed_stop_count || 0} 件・処理中のファイル転送 ${sh.active_transfers || 0} 件`);
    if (snap.storage_failure) alerts.push("保存・削除エラー: " + snap.storage_failure);
    if (sh.load_error) alerts.push("shell.json エラー: " + sh.load_error);
    const banner = $("alertBanner");
    if (alerts.length) {
      banner.textContent = alerts.join(" / ");
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    // Pending /shell approval card
    const sPendBox = $("pendingShellCard");
    const sPend = sh.pending_request;
    if (sPend) {
      sPendBox.classList.remove("hidden");
      sPendBox.innerHTML = `
        <div>
          <div class="list-row-title">
            <strong>高権限承認待ちリクエスト (<code>/shell</code>)</strong>
            <span class="badge red">保留残 ${esc(fmtSec(sPend.remaining_seconds) || "まもなく失効")}</span>
          </div>
          <div>承認すると、有効な shell トークンの全保持者が実行できます。申請者や予定操作に限定されません。</div>
          <div>OFF 後もジョブ ID があれば他の保持者の出力を取得できます。閲覧を止めるには対象トークンを失効してください。</div>
          <div class="pending-reason">理由: ${esc(sPend.reason)}</div>
          ${sPend.planned_summary ? `<div class="list-row-meta">予定操作: ${esc(sPend.planned_summary)}</div>` : ""}
          <div class="list-row-meta">ゲート全体の承認 · 認証: ${esc(sPend.requester_label)} (${esc(sPend.requester_id)}) · 申告名: ${esc(sPend.requester)} · 実行先: ${esc(sRunAs)} · ID: <code>${esc(sPend.id.slice(0, 8))}…</code></div>
        </div>
        <div class="btn-row">
          <button class="btn danger" data-approve-shell="${esc(sPend.id)}">PC から承認 (/shell ON)</button>
          <button class="btn" data-reject-shell="${esc(sPend.id)}">却下</button>
        </div>`;
    } else {
      sPendBox.classList.add("hidden");
      sPendBox.innerHTML = "";
    }

    // Pending /manage approval card
    const pendingBox = $("pendingManageCard");
    const pend = snap.pending_manage_request;
    if (pend) {
      pendingBox.classList.remove("hidden");
      pendingBox.innerHTML = `
        <div>
          <div class="list-row-title">
            <strong>承認待ちリクエスト (<code>/manage</code>)</strong>
            <span class="badge amber">保留残 ${esc(fmtSec(pend.remaining_seconds) || "まもなく失効")}</span>
          </div>
          <div>承認すると * スコープでも通常の管理操作が可能です。再起動とプロセス情報照会には master または明示的な provision が必要です。</div>
          <div class="pending-reason">理由: ${esc(pend.reason)}</div>
          <div class="list-row-meta">ゲート全体の承認 · 認証: ${esc(pend.requester_label)} (${esc(pend.requester_id)}) · 申告名: ${esc(pend.requester)} · ID: <code>${esc(pend.id.slice(0, 8))}…</code></div>
        </div>
        <div class="btn-row">
          <button class="btn primary" data-approve-manage="${esc(pend.id)}">PC から承認 (ON)</button>
          <button class="btn danger" data-reject-manage="${esc(pend.id)}">却下</button>
        </div>`;
    } else {
      pendingBox.classList.add("hidden");
      pendingBox.innerHTML = "";
    }

    // /manage Gate card
    const rCard = $("remoteConfigCard");
    const rBadge = $("remoteBadge");
    const rBtn = $("btnToggleRemote");
    rCard.className = snap.remote_config_enabled ? "card alert-warn" : "card";
    if (snap.remote_config_enabled) {
      rBadge.className = "badge amber";
      const by = snap.remote_config_approved_by ? ` / 承認: ${snap.remote_config_approved_by} (ゲート全体・${approvalOrigin(snap.remote_config_approval_source)})` : "";
      rBadge.textContent = `ON (明示停止まで有効${by})`;
      rBtn.className = "btn success";
      rBtn.textContent = "設定受付を OFF にする";
    } else {
      rBadge.className = "badge";
      rBadge.textContent = "OFF";
      rBtn.className = "btn primary";
      rBtn.textContent = "設定受付を ON にする";
    }
    $("manageReadiness").innerHTML = `
      <span class="readiness-pill ok"><span>✓</span> PC ローカル切替対応</span>
      <span class="readiness-pill ${manageAppReady ? "ok" : ""}"><span>${manageAppReady ? "✓" : "–"}</span> ${manageAppReady ? "iPhone 承認トークン発行済" : "iPhone 承認トークン未発行 (任意)"}</span>`;
    $("btnJumpManageToken").classList.toggle("hidden", manageAppReady);

    // /shell Gate card on Dashboard
    const sCard = $("shellStatusCard");
    const sBadge = $("shellBadge");
    const sMeta = $("shellMeta");
    const sBtn = $("btnToggleShell");
    const sSetupBtn = $("btnOpenShellSetup");
    const sKill = $("btnKillAllShell");
    const sHint = $("shellDashboardHint");
    const step1Done = !!(sh.config?.run_as_user && sh.config?.working_dir);
    const step2Done = !!sh.has_credentials;
    const step3Done = !!sh.config?.enabled;

    renderShellWorkDir(sh.workdir);
    $("btnReenrollShellWorkDir").disabled = !!(sh.enabled || sActiveTotal || sh.starting_count || sh.active_transfers || sh.unconfirmed_stop_count);
    sCard.className = sh.enabled ? "card alert-danger" : "card";
    sKill.classList.toggle("hidden", sActiveTotal === 0);

    $("shellReadiness").innerHTML = `
      <span class="readiness-pill ${step1Done ? "ok" : ""}"><span>${step1Done ? "✓" : "1"}</span> 標準ユーザー</span>
      <span class="readiness-pill ${step2Done ? "ok" : ""}"><span>${step2Done ? "✓" : "2"}</span> 資格情報</span>
      <span class="readiness-pill ${step3Done ? "ok" : "warn"}"><span>${step3Done ? "✓" : "3"}</span> オプトイン</span>
      <span class="readiness-pill ${execReady ? "ok" : "warn"}"><span>${execReady ? "✓" : "4"}</span> Muse トークン</span>`;

    if (sh.enabled) {
      sBadge.className = "badge red";
      const by = sh.approved_by ? ` / 承認: ${sh.approved_by} (ゲート全体・${approvalOrigin(sh.approval_source)})` : "";
      sBadge.textContent = sh.workdir?.failure ? "作業ディレクトリ検証エラー（実行不可）" : `ON (明示停止まで有効${by})`;
      sMeta.textContent = `実行アカウント: ${sRunAs} · 実行中: ${sh.active_exec_count || 0} / 常駐: ${sh.background_count || 0}`;
      sBtn.classList.remove("hidden");
      sBtn.className = "btn danger";
      sBtn.textContent = "シェルを OFF にして全停止を要求";
      sSetupBtn.classList.add("hidden");
    } else if (!step3Done) {
      sBadge.className = "badge";
      sBadge.textContent = "未オプトイン (OFF)";
      sMeta.textContent = step1Done && step2Done
        ? "標準ユーザーと資格情報は登録済みです。「ローカルシェル」タブの Step 3 でオプトインを有効にしてください。"
        : "「ローカルシェル」タブで Step 1〜4 を完了すると ON にできます。";
      sBtn.classList.add("hidden");
      sSetupBtn.classList.remove("hidden");
      sSetupBtn.textContent = step1Done && step2Done ? "Step 3: オプトインを有効にする" : "シェル設定を開く";
    } else {
      sBadge.className = stopping ? "badge amber" : "badge green";
      sBadge.textContent = stopping ? "停止未確認 (OFF)" : "待機中 (OFF)";
      sMeta.textContent = `実行アカウント: ${sRunAs} · 資格情報: ${step2Done ? "登録済" : "未登録"} · 常駐プロセス: ${sh.background_count || 0}`;
      sBtn.classList.remove("hidden");
      sBtn.className = "btn primary";
      sBtn.textContent = "シェルを ON にする";
      sSetupBtn.classList.add("hidden");
    }

    if (step3Done && !execReady) {
      sHint.classList.remove("hidden");
      sHint.innerHTML = `Muse 用の <code>shell</code> トークンが未発行です（マスタートークンは継承されません）。<button class="btn sm primary mt-sm" data-goto-tab="shell">Step 4 で Muse トークンを発行する</button>`;
    } else {
      sHint.classList.add("hidden");
      sHint.innerHTML = "";
    }

    // Sync /shell tab header controls & stepper if visible or already loaded
    updateShellStepperUI(sh, execReady, shellAppReady);
  }

  function updateShellStepperUI(sh, execReady, shellAppReady) {
    const c = sh.config || {};
    const step1 = !!(c.run_as_user && c.working_dir);
    const step2 = !!sh.has_credentials;
    const step3 = !!c.enabled;
    const step4 = !!execReady;
    // Multiple steps can need attention, but only one is current.
    const firstIncomplete = [step1, step2, step3, step4].indexOf(false) + 1;

    const setStep = (idx, done, active, stateText) => {
      const chip = $("stepChip" + idx);
      const num = $("stepNum" + idx);
      const state = $("stepState" + idx);
      if (!chip) return;
      chip.className = "step-chip" + (done ? " done" : active ? " active" : "");
      chip.ariaCurrent = idx === firstIncomplete ? "step" : null;
      num.textContent = done ? "✓" : String(idx);
      state.textContent = stateText;
    };

    setStep(1, step1, !step1, step1 ? c.run_as_user : "ユーザー・作業フォルダ未設定");
    setStep(2, step2, step1 && !step2, step2 ? (sh.credential_user || "資格情報登録済") : "パスワード未登録");
    setStep(3, step3, step1 && step2 && !step3, step3 ? "有効 (オプトイン済)" : "OFF (要有効化)");
    setStep(4, step4, step3 && !step4, step4 ? (shellAppReady ? "Muse + iPhone 発行済" : "Muse 発行済") : "Muse 用未発行");

    // Step 2 badge
    const credBadge = $("sCredBadge");
    if (credBadge) {
      credBadge.className = step2 ? "badge green" : "badge amber";
      credBadge.textContent = step2 ? "登録済" : "未登録";
    }
    const credStatus = $("sCredStatus");
    if (credStatus) {
      credStatus.textContent = step2
        ? `Windows 資格情報マネージャーに登録済（ユーザー: ${sh.credential_user || c.run_as_user || "登録済"} / パスワード非表示）`
        : "専用標準ユーザーのパスワードを Windows 資格情報マネージャーへ登録します（設定ファイルへ平文保存しません）。";
    }

    // Step 3 Opt-In panel
    const optPanel = $("optInPanel");
    const optBadge = $("sOptInBadge");
    const optTitle = $("optInTitle");
    const optDesc = $("optInDesc");
    const optBtn = $("btnToggleOptIn");
    if (optPanel) {
      if (step3) {
        optPanel.className = "optin-panel enabled";
        optBadge.className = "badge green";
        optBadge.textContent = "有効 (ON)";
        optTitle.textContent = "オプトイン有効化済み";
        optDesc.textContent = "ダッシュボードまたは右上のボタン、および iPhone 直接承認から /shell を ON/OFF できます。";
        optBtn.className = "btn danger";
        optBtn.textContent = "オプトインを無効にする";
      } else {
        optPanel.className = "optin-panel" + (step1 && step2 ? " needs-action" : "");
        optBadge.className = "badge amber";
        optBadge.textContent = "OFF (既定)";
        optTitle.textContent = step1 && step2
          ? "準備完了！オプトインを有効にすると ON にできます"
          : "現在は無効（既定 OFF）";
        optDesc.textContent = "このボタンを押すと shell.json のオプトイン設定が即時保存されます（別途「保存」ボタンを押す必要はありません）。";
        optBtn.className = "btn primary";
        optBtn.textContent = "オプトインを有効にする";
      }
    }

    // Next-step callout right after green verification when opt-in is still OFF
    const nextCallout = $("shellNextOptInCallout");
    if (nextCallout) {
      if (lastShellVerification?.ok && !step3) {
        nextCallout.classList.remove("hidden");
        nextCallout.innerHTML = `標準ユーザーの検証は完了しています。<strong>下の Step 3「オプトインを有効にする」</strong>を押すと、ダッシュボードから <code>/shell</code> を ON にできるようになります。`;
      } else {
        nextCallout.classList.add("hidden");
        nextCallout.innerHTML = "";
      }
    }

    // Step 4 Token badges
    const execBadge = $("shellExecTokBadge");
    if (execBadge) {
      execBadge.className = execReady ? "badge green" : "badge amber";
      execBadge.textContent = execReady ? "発行済" : "未発行";
    }
    const appBadge = $("shellAppTokBadge");
    if (appBadge) {
      appBadge.className = shellAppReady ? "badge green" : "badge";
      appBadge.textContent = shellAppReady ? "発行済" : "未発行 (任意)";
    }

    // Shell tab header direct ON/OFF button
    const tabBtn = $("btnShellTabToggle");
    if (tabBtn) {
      if (sh.enabled) {
        tabBtn.className = "btn danger";
        tabBtn.textContent = "シェルを OFF にして全停止を要求";
        tabBtn.disabled = false;
      } else if (!step3) {
        tabBtn.className = "btn";
        tabBtn.textContent = "Step 3 のオプトイン後に ON 可能";
        tabBtn.disabled = true;
      } else {
        tabBtn.className = "btn primary";
        tabBtn.textContent = "シェルを ON にする";
        tabBtn.disabled = false;
      }
    }
  }

  function setShellFormDirty(dirty) {
    shellFormDirty = dirty;
    const b = $("shellFormDirtyBadge");
    if (b) b.classList.toggle("hidden", !dirty);
  }

  function populateShellForm(c) {
    if (!c) return;
    $("sRunAs").value = c.run_as_user || "";
    $("sCredTarget").value = c.credential_target || "tsgateway:ShellUser";
    $("sWorkDir").value = c.working_dir || "";
    $("sWorkDirPolicy").value = c.workdir_policy || "report";
    $("sBinary").value = c.shell_binary || "powershell.exe";
    $("sCmdTimeout").value = c.command_timeout_seconds || 60;
    $("sMaxBg").value = c.max_background_processes || 8;
    $("sReqTTL").value = c.request_ttl_minutes || 15;
    $("sRetention").value = c.transcript_retention_days || 90;
    shellFormLoaded = true;
    setShellFormDirty(false);
  }

  function readShellInteger(id, label) {
    const { value, max } = $(id);
    if (!/^\d+$/.test(value) || Number(value) > Number(max)) {
      throw new Error(`${label}は 0〜${max} の整数で入力してください（0 は既定値）。`);
    }
    return Number(value);
  }

  function readShellFormConfig(enabledOverride) {
    return {
      enabled: typeof enabledOverride === "boolean" ? enabledOverride : !!(savedShellCfg?.enabled),
      run_as_user: $("sRunAs").value.trim(),
      credential_target: $("sCredTarget").value.trim() || "tsgateway:ShellUser",
      working_dir: $("sWorkDir").value,
      workdir_policy: $("sWorkDirPolicy").value,
      shell_binary: $("sBinary").value || "powershell.exe",
      command_timeout_seconds: readShellInteger("sCmdTimeout", "単発コマンドタイムアウト"),
      max_background_processes: readShellInteger("sMaxBg", "常駐プロセス上限"),
      request_ttl_minutes: readShellInteger("sReqTTL", "未承認リクエスト失効"),
      transcript_retention_days: readShellInteger("sRetention", "Transcript 保持日数"),
    };
  }

  function renderShellWorkDir(status) {
    const box = $("shellWorkDirStatus");
    box.classList.toggle("hidden", !status?.root);
    if (!status?.root) return;
    const lines = [`${status.policy} · ${status.enrolled ? "登録済" : "未登録"} · ${status.root}`];
    if (status.volume_guid) lines.push(`ボリューム ${status.volume_guid}`);
    if (status.failure) {
      const f = status.failure;
      lines.push(`${f.stage} / ${f.reason}${f.os_code ? ` (Win32 ${f.os_code})` : ""}`);
    }
    for (const f of status.findings || []) {
      const scope = f.in_scope ? "ルート配下" : "ルートより上";
      const mask = f.mask ? ` mask=0x${f.mask.toString(16)}` : "";
      const inherited = f.inherited ? " 継承" : "";
      const os = f.os_code ? ` (Win32 ${f.os_code})` : "";
      lines.push(`${f.directory} [${scope}] ${f.reason} ${f.sid || ""}${mask}${inherited}${os}`.trim());
    }
    box.textContent = lines.join("\n");
  }

  function renderShellVerify(v) {
    lastShellVerification = v || null;
    const box = $("shellVerifyBox");
    if (!v) {
      box.className = "hidden";
      box.textContent = "";
      return;
    }
    box.className = v.ok ? "callout ok" : "callout err";
    const sid = v.sid ? ` (SID: ${v.sid})` : "";
    box.textContent = `${v.ok ? "✔ 検証成功" : "✖ 検証失敗"}: ${v.detail || ""}${sid}`;
    if (currentSnap?.shell) {
      updateShellStepperUI(
        currentSnap.shell,
        currentSnap.shell.has_exec_token || (tokenReadiness.shell_exec || 0) > 0,
        currentSnap.shell.has_approver_token || (tokenReadiness.shell_approver || 0) > 0,
      );
    }
  }

  function approvalOrigin(source) {
    return ({local: "ローカル", bearer: "通常経路・端末未検証", device_verified: "端末検証済み"})[source] || "経路不明";
  }

  function transcriptBadge(r) {
    const failure = r.transcript_incomplete ? "終了記録の保存失敗"
      : r.output_incomplete ? "出力記録失敗"
      : r.status === "failed" ? "失敗" : "";
    const failed = failure || r.killed_reason || r.error || (r.exit_code && r.exit_code !== 0);
    const color = failed ? "red" : r.completed ? "green" : "amber";
    const label = failure || (r.completed ? `exit:${r.exit_code ?? "-"}` : "終了記録なし");
    return `<span class="badge ${color}">${esc(label)}</span>`;
  }

  function renderTranscriptList() {
    const q = ($("shellTranscriptFilter")?.value || "").trim().toLowerCase();
    const list = cachedTranscripts.filter((r) => {
      if (!q) return true;
      const hay = `${r.exec_id || ""} ${r.script || ""} ${r.mode || ""} ${r.exit_code ?? ""} ${r.killed_reason || ""}`.toLowerCase();
      return hay.includes(q);
    });
    $("shellTranscriptList").innerHTML = list.map((r) => `
      <div class="list-row">
        <div class="list-row-main">
          <div class="list-row-title">
            <span class="mono">${esc((r.started_at || "").replace("T", " ").slice(0, 19))}</span>
            <span class="badge ${r.mode === "background" ? "blue" : ""}">${esc(r.mode || "exec")}</span>
            ${transcriptBadge(r)}
          </div>
          <div class="list-row-meta mono">${esc((r.script || "").replace(/\s+/g, " ").slice(0, 80))}</div>
        </div>
        <button class="btn sm" data-view-transcript="${esc(r.exec_id)}">詳細</button>
      </div>`).join("") || '<div class="empty-state">表示できる Transcript はありません。</div>';
  }

  async function loadShellTab({ syncForm = false } = {}) {
    const [cfgData, trData] = await Promise.all([
      api("/api/shell/config"),
      api("/api/shell/transcripts?limit=50"),
    ]);
    const c = cfgData.config || {};
    savedShellCfg = c;
    if (syncForm || !shellFormLoaded) {
      populateShellForm(c);
    }
    $("sTranscriptDir").textContent = trData.transcript_dir || cfgData.transcript_dir || "";

    const shView = {
      ...(currentSnap?.shell || {}),
      config: c,
      has_credentials: !!cfgData.has_credentials,
      credential_user: cfgData.credential_user || "",
      has_exec_token: !!cfgData.has_exec_token,
      has_approver_token: !!cfgData.has_approver_token,
    };
    updateShellStepperUI(shView, !!cfgData.has_exec_token, !!cfgData.has_approver_token);

    const procs = trData.processes || [];
    $("shellProcList").innerHTML = procs.map((p) => `
      <div class="list-row">
        <div class="list-row-main">
          <div class="list-row-title">
            <span>${esc(p.label || p.id.slice(0, 8))}</span>
            <span class="badge ${p.running ? "red" : ""}">${p.running ? `稼働中 PID:${p.pid}` : `終了 code=${p.exit_code ?? "-"}`}</span>
            ${p.killed_reason ? `<span class="badge amber">${esc(p.killed_reason)}</span>` : ""}
          </div>
          <div class="list-row-meta mono">${esc(p.script_preview || "")}</div>
        </div>
        <div class="btn-row">
          ${p.running ? `<button class="btn sm danger" data-kill-shell-proc="${esc(p.id)}">停止 (Kill)</button>` : ""}
          <button class="btn sm" data-view-transcript="${esc(p.id)}">詳細</button>
        </div>
      </div>`).join("") || '<div class="empty-state">常駐プロセスはありません。</div>';

    cachedTranscripts = trData.records || [];
    renderTranscriptList();
  }

  async function showTranscriptDetail(id) {
    const data = await api("/api/shell/transcripts?id=" + encodeURIComponent(id));
    const r = data.record;
    if (!r) return;
    $("shellTranscriptDetail").classList.remove("hidden");
    $("stMeta").textContent = [
      `ID: ${r.exec_id}`,
      `アカウント: ${r.run_as_user}`,
      `承認元: ${r.approver || "-"}`,
      `呼出元: ${r.caller || "-"}`,
      `exit: ${r.exit_code ?? "-"}`,
      r.duration_ms ? `${r.duration_ms}ms` : "",
      r.killed_reason ? `kill: ${r.killed_reason}` : "",
      r.output_incomplete ? "出力の取得が不完全" : "",
      r.output_encoding_lossy ? "出力中の無効な UTF-8 を置換" : "",
      r.termination_unconfirmed ? "記録時にプロセスの終了を確認できず" : "",
      r.transcript_incomplete ? "終了記録の保存に失敗" : "",
      r.error ? `err: ${r.error}` : "",
      r.stdout_file ? `stdout 保存ファイル: ${r.stdout_file}` : "",
      r.stderr_file ? `stderr 保存ファイル: ${r.stderr_file}` : "",
      r.output_error ? `出力の記録エラー: ${r.output_error}` : "",
    ].filter(Boolean).join(" · ");
    $("stScript").textContent = r.script || "";
    $("stStdout").textContent = (r.stdout || "(空)") + (r.stdout_truncated ? "\n…[表示上限]" : "");
    $("stStderr").textContent = (r.stderr || "(空)") + (r.stderr_truncated ? "\n…[表示上限]" : "");
  }

  function renderSessionMetadata(data) {
    $("verTag").textContent = data.version || "";
    $("autostartWrap").classList.toggle("hidden", !data.autostart_supported);
    $("chkAutostart").checked = !!data.autostart_enabled;
  }

  async function refreshStatus() {
    const generation = statusGeneration;
    const data = await api("/api/status");
    if (generation !== statusGeneration) return refreshStatus();
    renderSessionMetadata(data);
    renderSnapshot(data.snapshot, data.token_readiness);
  }

  function tokenActive(t, now) {
    return !t.revoked && (t.expires_at == null || Date.parse(t.expires_at) > now);
  }

  function updateTokenRoleCards(scoped, now) {
    const countActive = (scope) => (scoped || []).filter((t) => {
      return tokenActive(t, now) && (t.scopes || []).includes(scope);
    }).length;

    const mCnt = countActive("approve:manage");
    const seCnt = countActive("shell");
    const saCnt = countActive("approve:shell");

    const setStat = (id, cnt, warnWhenZero) => {
      const el = $(id);
      if (!el) return;
      if (cnt > 0) {
        el.className = "badge green";
        el.textContent = `有効 ${cnt}件`;
      } else {
        el.className = warnWhenZero ? "badge amber" : "badge";
        el.textContent = "未発行";
      }
    };
    setStat("tokStatManageApp", mCnt, false);
    setStat("tokStatShellExec", seCnt, true);
    setStat("tokStatShellApp", saCnt, false);
  }

  async function loadTokens() {
    const data = await api("/api/tokens");
    $("masterPath").textContent = data.master_path || "";
    $("masterRecoveryWarning").classList.toggle("hidden", !data.master_recovered);
    $("masterTokenVal").value = "";
    $("masterTokenVal").placeholder = "再生成時のみ表示されます";
    const now = Date.now();
    updateTokenRoleCards(data.scoped, now);
    $("scopedList").innerHTML = (data.scoped || []).map((t) => `
      <div class="list-row">
        <div class="list-row-main">
          <div class="list-row-title">
            <span>${esc(t.label)}</span>
            <code>${esc(t.prefix)}…</code>
            ${(t.scopes || []).map((sc) => `<span class="badge blue">${esc(sc)}</span>`).join("")}
            ${t.revoked ? '<span class="badge red">失効済</span>'
              : tokenActive(t, now) ? '<span class="badge green">有効</span>'
              : '<span class="badge amber">期限切れ</span>'}
          </div>
          <div class="list-row-meta">作成: ${esc((t.created_at || "").replace("T", " ").slice(0, 19))}${t.expires_at ? ` · 期限: ${esc(t.expires_at.replace("T", " ").slice(0, 19))}` : " · 無期限"}</div>
        </div>
        <div class="btn-row">
          ${!t.revoked ? `<button class="btn sm danger" data-revoke-tok="${esc(t.id)}">失効</button>` : ""}
          <button class="btn sm ghost danger" data-del-tok="${esc(t.id)}">削除</button>
        </div>
      </div>`).join("") || '<div class="empty-state">スコープ付きトークンは未発行です。</div>';
  }

  function renderAuditRows() {
    const q = ($("auditSearch")?.value || "").trim().toLowerCase();
    const rows = cachedAuditEvents.filter((ev) => {
      if (!q) return true;
      const hay = `${ev.kind || ""} ${ev.service || ""} ${ev.action || ""} ${ev.method || ""} ${ev.path || ""} ${ev.token || ""} ${ev.tailscale_user || ""} ${ev.detail || ""} ${ev.error || ""} ${JSON.stringify(ev.shell_workdir || "")}`.toLowerCase();
      return hay.includes(q);
    });
    $("auditRows").innerHTML = rows.map((ev) => `
      <tr>
        <td data-label="時刻" class="mono">${esc((ev.ts || "").replace("T", " ").slice(0, 19))}</td>
        <td data-label="種別"><span class="badge ${ev.kind === "auth_denied" || ev.kind === "exposure" ? "red" : ev.kind === "shell" ? "amber" : ""}">${esc(ev.kind)}</span></td>
        <td data-label="サービス">${esc(ev.service || "-")}</td>
        <td data-label="操作 / パス" class="mono">${esc(ev.action || `${ev.method || ""} ${ev.path || ""}`)}</td>
        <td data-label="状態">${ev.status ? `${ev.status} ${esc(ev.error || "")}` : esc(ev.error || "-")}</td>
        <td data-label="トークン / ユーザー">${esc([ev.token, ev.tailscale_user].filter(Boolean).join(" / ") || "-")}</td>
        <td data-label="詳細">${esc(ev.detail || (ev.shell_workdir ? JSON.stringify(ev.shell_workdir) : ev.latency_ms ? ev.latency_ms + "ms" : ""))}</td>
      </tr>`).join("") || '<tr><td colspan="7" class="muted">該当するログはありません。</td></tr>';
  }

  async function loadAudit() {
    const kind = $("auditKind").value;
    const data = await api("/api/audit?limit=200&kind=" + encodeURIComponent(kind));
    cachedAuditEvents = data.events || [];
    renderAuditRows();
  }

  async function ensureStep1SavedIfNeeded() {
    const curRunAs = $("sRunAs").value.trim();
    const curWorkDir = $("sWorkDir").value;
    const needsSave = shellFormDirty ||
      (curRunAs && curRunAs !== (savedShellCfg?.run_as_user || "")) ||
      (curWorkDir && curWorkDir !== (savedShellCfg?.working_dir || ""));
    if (!needsSave) return;
    const cfg = readShellFormConfig(savedShellCfg?.enabled || false);
    const res = await api("/api/shell/config", "POST", cfg);
    savedShellCfg = res.config || cfg;
    setShellFormDirty(false);
    renderSnapshot(res.snapshot);
  }

  async function issuePresetToken(preset, revealContainerId) {
    const specs = {
      manage_approver: {
        label: "iphone-manage-approver",
        scopes: ["approve:manage"],
        title: "iPhone /manage 承認専用トークン (approve:manage)",
        note: "この 1 回のみ表示されます。iPhone ショートカット 1 に保管し、Muse には絶対に渡さないでください。",
        toast: "iPhone /manage 承認用トークンを発行しました",
      },
      shell_exec: {
        label: "muse-shell-exec",
        scopes: ["shell"],
        title: "Muse /shell 実行専用トークン (shell)",
        note: "この 1 回のみ表示されます。このトークンをコピーして Muse のシェル設定へ渡してください（承認権限はありません）。",
        toast: "Muse /shell 実行用トークン (shell) を発行しました",
      },
      shell_approver: {
        label: "iphone-shell-approver",
        scopes: ["approve:shell"],
        title: "iPhone /shell 承認専用トークン (approve:shell)",
        note: "この 1 回のみ表示されます。Face ID 保護下の iPhone ショートカット 2 のみに保管し、Muse には絶対に渡さないでください。",
        toast: "iPhone /shell 承認用トークン (approve:shell) を発行しました",
      },
    };
    const sp = specs[preset];
    const res = await api("/api/tokens/scoped/create", "POST", {
      label: sp.label,
      scopes: sp.scopes,
      ttl_hours: 0,
    });
    renderTokenReveal(revealContainerId, sp.title, sp.note, res.plaintext);
    if (res.snapshot) {
      renderSnapshot(res.snapshot, res.token_readiness);
    }
    if ($("tab-tokens").classList.contains("active")) {
      loadTokens().catch(reportError);
    }
    if ($("tab-shell").classList.contains("active")) {
      loadShellTab({ syncForm: false }).catch(reportError);
    }
    showToast(sp.toast, "ok");
  }

  function showStopResult(res, success, gateClosed) {
    if (res.all_terminated) return showToast(success, "ok");
    const ids = (res.remaining_job_ids || []).join(", ");
    const retry = res.termination_retrying ? "停止を再試行中" : "状態を確認してください";
    showToast(`${gateClosed ? "ゲート閉鎖済み・" : ""}終了未確認: ${ids || "ジョブなし"} / 転送 ${res.remaining_transfers || 0} 件・${retry}`, "err");
  }

  async function toggleShellRuntime(next) {
    const res = await api("/api/shell/toggle", "POST", { enabled: next });
    renderSnapshot(res.snapshot);
    if (next) showToast("/shell を ON にしました（明示停止・Panic OFF まで有効）", "info");
    else showStopResult(res, "/shell を閉じ、ジョブと転送の停止を確認しました", true);
    if ($("tab-shell").classList.contains("active")) {
      loadShellTab({ syncForm: false }).catch(reportError);
    }
  }

  // Mark Step 1 form dirty on user edit
  ["sRunAs", "sWorkDir", "sWorkDirPolicy", "sBinary", "sCredTarget", "sCmdTimeout", "sMaxBg", "sReqTTL", "sRetention"].forEach((id) => {
    const el = $(id);
    if (el) {
      el.addEventListener("input", () => setShellFormDirty(true));
      el.addEventListener("change", () => setShellFormDirty(true));
    }
  });

  // Event delegation
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    if (btn.id === "btnLogout" || btn.id === "btnRetryLogout") {
      await logout();
      return;
    }
    if (!unlocked) return;

    if (btn.matches(".nav-item") && btn.dataset.tab) {
      switchTab(btn.dataset.tab);
      return;
    }
    if (btn.dataset.gotoTab) {
      switchTab(btn.dataset.gotoTab);
      return;
    }
    if (btn.dataset.copyToken) {
      await copyText(btn.dataset.copyToken, "トークンをクリップボードにコピーしました");
      return;
    }
    if (btn.dataset.dismissReveal) {
      const box = $(btn.dataset.dismissReveal);
      if (box) {
        box.classList.add("hidden");
        box.innerHTML = "";
      }
      return;
    }

    try {
      if (btn.id === "btnToggleRemote") {
        if (!currentSnap) return;
        const next = !currentSnap.remote_config_enabled;
        const res = await api("/api/remote-config/toggle", "POST", { enabled: next });
        renderSnapshot(res.snapshot);
        showToast(next ? "Muse 設定受付を ON にしました（明示停止まで有効）" : "Muse 設定受付を OFF にしました", "ok");
      } else if (btn.id === "btnJumpManageToken") {
        switchTab("tokens");
      } else if (btn.id === "btnOpenShellSetup" || btn.id === "btnStripOpenShell") {
        switchTab("shell");
      } else if (btn.id === "btnStripStopShell") {
        await toggleShellRuntime(false);
      } else if (btn.id === "btnToggleShell" || btn.id === "btnShellTabToggle") {
        if (!currentSnap) return;
        await toggleShellRuntime(!currentSnap.shell?.enabled);
      } else if (btn.dataset.approveManage) {
        const res = await api("/api/remote-config/approve", "POST", { request_id: btn.dataset.approveManage });
        renderSnapshot(res.snapshot);
        showToast("保留中の /manage リクエストを承認しました", "ok");
      } else if (btn.dataset.rejectManage) {
        const res = await api("/api/remote-config/reject", "POST", { request_id: btn.dataset.rejectManage, reason: "" });
        renderSnapshot(res.snapshot);
        showToast("保留中の /manage リクエストを却下しました");
      } else if (btn.dataset.approveShell) {
        const res = await api("/api/shell/approve", "POST", { request_id: btn.dataset.approveShell });
        renderSnapshot(res.snapshot);
        showToast("/shell リクエストを承認しました（明示停止まで有効）");
      } else if (btn.dataset.rejectShell) {
        const res = await api("/api/shell/reject", "POST", { request_id: btn.dataset.rejectShell, reason: "" });
        renderSnapshot(res.snapshot);
        showToast("/shell リクエストを却下しました");
      } else if (btn.id === "btnKillAllShell" || btn.id === "btnKillAllShellTab") {
        const res = await api("/api/shell/kill-all", "POST", {});
        renderSnapshot(res.snapshot);
        showStopResult(res, "全シェルプロセスの終了を確認しました", false);
        if ($("tab-shell").classList.contains("active")) loadShellTab({ syncForm: false }).catch(reportError);
      } else if (btn.id === "btnSaveShellCfg") {
        const cfg = readShellFormConfig(savedShellCfg?.enabled || false);
        const res = await api("/api/shell/config", "POST", cfg);
        savedShellCfg = res.config || cfg;
        setShellFormDirty(false);
        renderSnapshot(res.snapshot);
        showToast("Step 1 の基本設定を保存しました", "ok");
        loadShellTab({ syncForm: true }).catch(reportError);
      } else if (btn.id === "btnSaveShellCred") {
        const pass = $("sCredPass").value;
        if (!pass) {
          showToast("パスワードを入力してください", "err");
          return;
        }
        await ensureStep1SavedIfNeeded();
        const res = await api("/api/shell/credentials", "POST", {
          username: $("sCredUser").value.trim() || $("sRunAs").value.trim(),
          password: pass,
        });
        $("sCredPass").value = "";
        renderSnapshot(res.snapshot);
        renderShellVerify(res.verification);
        showToast(
          res.verification?.ok
            ? "資格情報を登録し、標準ユーザーの検証に成功しました"
            : "資格情報を保存しましたが検証エラーがあります: " + (res.verification?.detail || ""),
          res.verification?.ok ? "ok" : "err",
        );
        loadShellTab({ syncForm: false }).catch(reportError);
      } else if (btn.id === "btnVerifyShellUser") {
        await ensureStep1SavedIfNeeded();
        const res = await api("/api/shell/verify-user", "POST", {});
        renderSnapshot(res.snapshot);
        renderShellVerify(res.verification);
        showToast(
          res.ok ? "専用標準ユーザーの検証に成功しました" : "検証エラー: " + (res.verification?.detail || ""),
          res.ok ? "ok" : "err",
        );
      } else if (btn.id === "btnReenrollShellWorkDir") {
        if (shellFormDirty) {
          showToast("再登録する前に作業ディレクトリの設定を保存してください", "err");
          return;
        }
        if (!confirm("保存済みの作業ディレクトリを確認し、登録済みのボリュームとディレクトリ ID を置き換えますか？")) return;
        const res = await api("/api/shell/workdir/reenroll", "POST", {});
        renderSnapshot(res.snapshot);
        showToast("作業ディレクトリを再登録しました", "ok");
      } else if (btn.id === "btnDelShellCred") {
        if (!confirm("Windows 資格情報マネージャーから専用ユーザーの資格情報を削除しますか？")) return;
        const res = await api("/api/shell/credentials/delete", "POST", {});
        renderSnapshot(res.snapshot);
        renderShellVerify(null);
        showToast("資格情報を削除しました");
        loadShellTab({ syncForm: false }).catch(reportError);
      } else if (btn.id === "btnToggleOptIn") {
        const nextOptIn = !(savedShellCfg?.enabled);
        if (nextOptIn) {
          const runAs = $("sRunAs").value.trim();
          const workDir = $("sWorkDir").value.trim();
          if (!runAs || !workDir) {
            showToast("先に Step 1 の実行ユーザーと作業ディレクトリを入力してください", "err");
            return;
          }
        } else {
          if (!confirm("ジョブやファイル転送が稼働中の場合は無効化できません。先に /shell を OFF にして停止を確認してください。オプトインを無効にしますか？")) return;
        }
        const cfg = readShellFormConfig(nextOptIn);
        const res = await api("/api/shell/config", "POST", cfg);
        savedShellCfg = res.config || cfg;
        setShellFormDirty(false);
        renderSnapshot(res.snapshot);
        showToast(
          nextOptIn
            ? "Step 3: /shell 機能のオプトインを有効化しました！ダッシュボードまたは右上ボタンから ON にできます"
            : "/shell 機能のオプトインを無効化しました",
          "ok",
        );
        loadShellTab({ syncForm: true }).catch(reportError);
      } else if (btn.id === "btnIssueShellExecInline") {
        await issuePresetToken("shell_exec", "shellTokenReveal");
      } else if (btn.id === "btnIssueShellApproverInline") {
        await issuePresetToken("shell_approver", "shellTokenReveal");
      } else if (btn.id === "btnIssueManageApprover") {
        await issuePresetToken("manage_approver", "newTokenReveal");
      } else if (btn.id === "btnIssueShellExec") {
        await issuePresetToken("shell_exec", "newTokenReveal");
      } else if (btn.id === "btnIssueShellApprover") {
        await issuePresetToken("shell_approver", "newTokenReveal");
      } else if (btn.id === "btnRefreshShell") {
        loadShellTab({ syncForm: false }).catch(reportError);
        showToast("シェル状態を更新しました");
      } else if (btn.dataset.killShellProc) {
        const res = await api("/api/shell/processes/kill", "POST", { id: btn.dataset.killShellProc });
        renderSnapshot(res.snapshot);
        showToast(res.killed ? "プロセスを強制終了しました" : "プロセスは既に終了しています");
        loadShellTab({ syncForm: false }).catch(reportError);
      } else if (btn.dataset.viewTranscript) {
        await showTranscriptDetail(btn.dataset.viewTranscript);
      } else if (btn.id === "btnCloseTranscript") {
        $("shellTranscriptDetail").classList.add("hidden");
      } else if (btn.id === "btnCopyStScript") {
        await copyText($("stScript").textContent, "実行コマンドをコピーしました");
      } else if (btn.id === "btnCopyStStdout") {
        await copyText($("stStdout").textContent, "stdout をコピーしました");
      } else if (btn.id === "btnPanic") {
        const res = await api("/api/experimental/panic-off", "POST");
        renderSnapshot(res.snapshot);
        showStopResult(res, "/manage・/shell を閉じ、ジョブと転送の停止を確認しました", true);
        if ($("tab-shell").classList.contains("active")) loadShellTab({ syncForm: false }).catch(reportError);
      } else if (btn.id === "btnToggleMaster") {
        const inp = $("masterTokenVal");
        if (!inp.value) return showToast("再生成時のみ表示できます", "warn");
        const nextType = inp.type === "password" ? "text" : "password";
        inp.type = nextType;
        btn.textContent = nextType === "text" ? "隠す" : "表示";
      } else if (btn.id === "btnCopyMaster") {
        if (!$("masterTokenVal").value) return showToast("再生成時のみコピーできます", "warn");
        await copyText($("masterTokenVal").value, "マスタートークンをコピーしました");
      } else if (btn.id === "btnRotateMaster") {
        if (!confirm("マスタートークンを再生成します。Muse 側のトークン更新も必要になります。続行しますか？")) return;
        const res = await api("/api/tokens/master/rotate", "POST", {});
        $("masterTokenVal").value = res.master_token;
        $("masterRecoveryWarning").classList.add("hidden");
        showToast("マスタートークンを再生成しました", "ok");
      } else if (btn.id === "btnCreateScoped") {
        const hours = $("tHours");
        const ttlHours = Number(hours.value);
        if (!/^\d+$/.test(hours.value) || ttlHours > Number(hours.max)) {
          return showToast(`有効期限は 0 から ${hours.max} までの整数で入力してください。`, "err");
        }
        if (ttlHours === 0 && !confirm("無期限のカスタムトークンを発行しますか？")) return;
        const scopes = $("tScopes").value.split(",").map((x) => x.trim()).filter(Boolean);
        const label = $("tLabel").value.trim();
        const res = await api("/api/tokens/scoped/create", "POST", {
          label,
          scopes,
          ttl_hours: ttlHours,
        });
        renderTokenReveal(
          "newTokenReveal",
          `カスタムトークン発行完了: ${label} (${scopes.join(", ")})`,
          "この 1 回のみ表示されます。必要な場所へコピーして保管してください。",
          res.plaintext,
        );
        if (res.snapshot) renderSnapshot(res.snapshot, res.token_readiness);
        loadTokens().catch(reportError);
        showToast("カスタムスコープトークンを発行しました", "ok");
      } else if (btn.id === "btnRefreshTokens") {
        loadTokens().catch(reportError);
      } else if (btn.dataset.revokeTok) {
        const res = await api("/api/tokens/scoped/revoke", "POST", { id: btn.dataset.revokeTok, remove: false });
        if (res.snapshot) renderSnapshot(res.snapshot, res.token_readiness);
        loadTokens().catch(reportError);
        showToast("トークンを失効しました");
      } else if (btn.dataset.delTok) {
        const res = await api("/api/tokens/scoped/revoke", "POST", { id: btn.dataset.delTok, remove: true });
        if (res.snapshot) renderSnapshot(res.snapshot, res.token_readiness);
        loadTokens().catch(reportError);
        showToast("トークンを削除しました");
      } else if (btn.id === "btnRefreshAudit") {
        loadAudit().catch(reportError);
      }
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  $("auditKind").addEventListener("change", () => loadAudit().catch(reportError));
  $("auditSearch").addEventListener("input", renderAuditRows);
  $("shellTranscriptFilter").addEventListener("input", renderTranscriptList);

  $("chkAutostart").addEventListener("change", async (e) => {
    try {
      await api("/api/autostart", "POST", { enabled: e.target.checked });
      showToast("自動起動設定を更新しました", "ok");
    } catch (err) {
      e.target.checked = !e.target.checked;
      showToast(err.message, "err");
    }
  });

  const autoShell = $("chkAutoShell");
  const autoManage = $("chkAutoManage");

  function setStartupStatus(message) {
    for (const input of [autoShell, autoManage]) {
      input.disabled = !!message;
      input.indeterminate = !!message;
    }
    $("startupStatus").textContent = message;
    $("startupStatus").classList.toggle("hidden", !message);
  }

  function applyStartupSettings(s) {
    if (typeof s?.auto_enable_shell !== "boolean" || typeof s?.auto_enable_manage !== "boolean") {
      throw new Error("起動時の自動有効化設定の応答が不正です");
    }
    autoShell.checked = s.auto_enable_shell;
    autoManage.checked = s.auto_enable_manage;
    setStartupStatus("");
  }

  async function loadStartupSettings() {
    setStartupStatus("設定を読み込み中…");
    try {
      applyStartupSettings(await api("/api/startup"));
    } catch (err) {
      if (!unlocked) return;
      setStartupStatus("設定を確認できません。画面を再読み込みしてください。");
      reportError(err);
    }
  }

  async function saveStartupSettings() {
    if (!unlocked || autoShell.disabled || autoManage.disabled) return;
    setStartupStatus("設定を保存中…");
    try {
      applyStartupSettings(await api("/api/startup", "POST", {
        auto_enable_shell: autoShell.checked,
        auto_enable_manage: autoManage.checked,
      }));
      showToast("起動時の自動有効化設定を更新しました", "ok");
    } catch (err) {
      if (!unlocked) return;
      reportError(err);
      await loadStartupSettings();
    }
  }

  autoShell.addEventListener("change", saveStartupSettings);
  autoManage.addEventListener("change", saveStartupSettings);

  async function init() {
    const code = new URLSearchParams(location.hash.slice(1)).get("code");
    if (location.hash) history.replaceState(null, "", location.pathname + location.search);
    if (code !== null) {
      const data = await send("/auth", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
        referrerPolicy: "same-origin",
        signal: requests.signal,
      });
      if (typeof data?.session_proof !== "string" || !data.session_proof) throw new Error("invalid session proof");
      sessionStorage.setItem(proofKey, data.session_proof);
      sessionProof = data.session_proof;
    } else {
      sessionProof = sessionStorage.getItem(proofKey) || "";
      if (!sessionProof) return;
    }

    const session = await api("/api/session");
    if (typeof session?.csrf_token !== "string" || !session.csrf_token) throw new Error("invalid CSRF token");
    csrfToken = session.csrf_token;
    renderSessionMetadata(session);
    $("lockedScreen").classList.add("hidden");
    $("adminConsole").inert = false;
    $("adminConsole").classList.remove("hidden");
    unlocked = true;
    loadStartupSettings();
    pollTimer = setInterval(() => refreshStatus().catch(reportError), 5000);
    refreshStatus().catch(reportError);
  }

  window.addEventListener("pagehide", () => {
    logoutRequests.abort();
    clearCredentials();
    lockConsole(reopenMessage);
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) location.reload();
  });
  init().catch(() => {
    if (requests.signal.aborted) return;
    clearCredentials();
    lockConsole(reopenMessage);
  });
})();
