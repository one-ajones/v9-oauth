// Project V9 OAuth consent page (ADR-011).
// Static page: Supabase Auth (OAuth 2.1 server) redirects here with
// ?authorization_id=…; the owner signs in, passes TOTP (aal2) and approves.
// The publishable key below is public by design; anon/authenticated roles
// have no table or function privileges in this project.
(function () {
  "use strict";

  var SUPABASE_URL = "https://ogiafjgjulbheoivgcnd.supabase.co";
  var PUBLISHABLE_KEY = "sb_publishable_OV1hqCQ7mdcjLy3Qd-hj3w_UtLHqzLl";
  var EXPECTED_REDIRECT_HOSTS = ["chatgpt.com", "chat.openai.com", "openai.com"];

  // Refuse to render inside a frame (clickjacking); meta CSP cannot set frame-ancestors.
  if (window.top !== window.self) return;

  var $ = function (id) { return document.getElementById(id); };
  var sections = ["signin", "mfa-enroll", "mfa-challenge", "consent", "account"];
  var params = new URLSearchParams(window.location.search);
  var authorizationId = params.get("authorization_id");
  if (authorizationId !== null && !/^[A-Za-z0-9_-]{8,128}$/.test(authorizationId)) authorizationId = "invalid";

  // Session lives only in this tab (sessionStorage) and is cleared after a decision:
  // github.io origins are shared across all of the owner's project pages.
  var client = window.supabase.createClient(SUPABASE_URL, PUBLISHABLE_KEY, {
    auth: { storage: window.sessionStorage, storageKey: "v9-oauth-consent", persistSession: true,
      autoRefreshToken: true, detectSessionInUrl: false },
  });

  var enrollingFactorId = null;

  function show(id) {
    sections.forEach(function (s) { $(s).hidden = s !== id; });
  }
  function status(text, isError) {
    var el = $("status");
    el.textContent = text || "";
    el.className = isError ? "error" : "";
  }
  function busy(on) {
    Array.prototype.forEach.call(document.querySelectorAll("button"), function (b) { b.disabled = on; });
  }
  function fail(prefix, error) {
    busy(false);
    status(prefix + ": " + ((error && error.message) || "unknown error"), true);
  }

  async function route() {
    var s = await client.auth.getSession();
    if (s.error) return fail("Session error", s.error);
    if (!s.data.session) {
      status(authorizationId ? "Sign in to approve the connection." : "Sign in to set up your account.");
      return show("signin");
    }
    var user = s.data.session.user;
    var factors = await client.auth.mfa.listFactors();
    if (factors.error) return fail("Could not read two-factor status", factors.error);
    var verified = factors.data.totp || [];
    if (verified.length === 0) return startEnroll(factors.data.all || []);

    var aal = await client.auth.mfa.getAuthenticatorAssuranceLevel();
    if (aal.error) return fail("Could not read assurance level", aal.error);
    if (aal.data.currentLevel !== "aal2") {
      status("Enter the code from your authenticator app.");
      $("challenge-btn").dataset.factorId = verified[0].id;
      return show("mfa-challenge");
    }

    if (!authorizationId) {
      $("account-who").textContent = user.email || user.id;
      status("");
      return show("account");
    }
    if (authorizationId === "invalid") return fail("Invalid request", { message: "malformed authorization_id" });
    return loadConsent(user);
  }

  async function startEnroll(allFactors) {
    // Remove abandoned unverified TOTP factors so enrolment can be retried.
    for (var i = 0; i < allFactors.length; i++) {
      var f = allFactors[i];
      if (f.factor_type === "totp" && f.status !== "verified") await client.auth.mfa.unenroll({ factorId: f.id });
    }
    var r = await client.auth.mfa.enroll({ factorType: "totp", friendlyName: "V9 authenticator" });
    if (r.error) return fail("Could not start two-factor setup", r.error);
    enrollingFactorId = r.data.id;
    $("qr").src = r.data.totp.qr_code;
    $("secret").textContent = r.data.totp.secret;
    status("Two-factor authentication is required before connecting.");
    show("mfa-enroll");
  }

  async function loadConsent(user) {
    status("Loading request…");
    var r = await client.auth.oauth.getAuthorizationDetails(authorizationId);
    if (r.error) return fail("Could not load the authorization request", r.error);
    var d = r.data;
    if (!("authorization_id" in d)) {
      if (d.redirect_url) return finish(d.redirect_url);
      return fail("Unexpected response", { message: "no authorization details" });
    }
    $("client-name").textContent = (d.client && (d.client.name || d.client.client_name)) || "unknown app";
    $("who").textContent = user.email || user.id;
    $("redirect-uri").textContent = d.redirect_uri || "unknown";
    $("scope").textContent = (d.scope && d.scope.trim()) || "(none)";
    var host = "";
    try { host = new URL(d.redirect_uri).hostname; } catch (e) { host = ""; }
    var expected = EXPECTED_REDIRECT_HOSTS.some(function (h) { return host === h || host.endsWith("." + h); });
    var local = /^(127\.0\.0\.1|localhost|\[::1\])$/.test(host);
    if (expected) status("Check the details, then approve or deny.");
    else if (local) status("This request returns to an app on this computer (for example the ChatGPT/Codex desktop app). Approve only if you just started its sign-in.", true);
    else status("Warning: this request does not return to ChatGPT. Deny it unless you started it yourself.", true);
    show("consent");
  }

  // https everywhere, except native apps' loopback callbacks (RFC 8252 section 7.3),
  // e.g. the Codex/ChatGPT desktop MCP client's http://127.0.0.1:<port>/callback.
  function isAllowedRedirect(url) {
    var u;
    try { u = new URL(url); } catch (e) { return false; }
    if (u.protocol === "https:") return true;
    return u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "[::1]" || u.hostname === "localhost");
  }

  async function finish(url) {
    if (!isAllowedRedirect(url)) return fail("Refusing redirect", { message: "redirect is not https or a local app callback" });
    status("Returning to the app…");
    await client.auth.signOut({ scope: "local" });
    window.location.assign(url);
  }

  async function decide(approve) {
    busy(true);
    var fn = approve ? client.auth.oauth.approveAuthorization : client.auth.oauth.denyAuthorization;
    var r = await fn.call(client.auth.oauth, authorizationId, { skipBrowserRedirect: true });
    if (r.error) return fail(approve ? "Approval failed" : "Denial failed", r.error);
    if (!r.data || !r.data.redirect_url) return fail("Unexpected response", { message: "no redirect_url" });
    return finish(r.data.redirect_url);
  }

  $("signin-btn").addEventListener("click", async function () {
    busy(true);
    var r = await client.auth.signInWithPassword({ email: $("email").value.trim(), password: $("password").value });
    $("password").value = "";
    if (r.error) return fail("Sign-in failed", r.error);
    busy(false);
    route();
  });

  $("enroll-btn").addEventListener("click", async function () {
    busy(true);
    var r = await client.auth.mfa.challengeAndVerify({ factorId: enrollingFactorId, code: $("enroll-code").value.trim() });
    if (r.error) return fail("Code not accepted", r.error);
    busy(false);
    route();
  });

  $("challenge-btn").addEventListener("click", async function () {
    busy(true);
    var r = await client.auth.mfa.challengeAndVerify({ factorId: this.dataset.factorId, code: $("challenge-code").value.trim() });
    if (r.error) return fail("Code not accepted", r.error);
    busy(false);
    route();
  });

  $("approve-btn").addEventListener("click", function () { decide(true); });
  $("deny-btn").addEventListener("click", function () { decide(false); });
  $("signout-btn").addEventListener("click", async function () {
    await client.auth.signOut({ scope: "local" });
    route();
  });

  $("app").hidden = false;
  route().catch(function (e) { fail("Unexpected error", e); });
})();
