"use strict";
const params = new URLSearchParams(location.search);
const id = params.get("id");
const inventory = params.get("view") === "catalog" && id === null;
const details = document.getElementById("details");
const actions = document.getElementById("actions");
const line = document.getElementById("status");
if (inventory) {
  document.getElementById("title").textContent = "Credential catalog";
  document.getElementById("notice").textContent =
    "These controls manage an inventory record only. They cannot enroll or revoke a passkey in Entra or disable a Key Vault key.";
}
function field(name, value) {
  const label = document.createElement("dt");
  const text = document.createElement("dd");
  label.textContent = name;
  text.textContent = value;
  details.append(label,text);
}
function button(label, action, handler) {
  const b = document.createElement("button");
  b.textContent = label;
  b.dataset.action = action;
  b.onclick = handler;
  actions.append(b);
}
function confirmAction(label, action, payload) {
  actions.replaceChildren();
  line.textContent = "Confirm “" + label + "” for the record shown above.";
  button("Confirm " + label.toLowerCase(), action, () => load(payload));
  button("Cancel", "back", () => load());
}
function catalogView(row) {
  field("Test account", row.account);
  field("Status", row.status);
  field("Revision", row.revision);
  if (!row.recordId) {
    line.textContent = "No record imported. Complete independent registration before importing metadata.";
    return;
  }
  field("Record",row.recordId);
  if (row.keyStatus) field("Key version",row.keyStatus);
  field("Observed registration counter",row.observedSignCount);
  const choices = row.status === "active" ? [["Suspend","suspend"],["Reconcile","reconcile"]] :
    row.status === "disabled" ? [["Resume","resume"]] : [];
  if (row.status !== "deleted") choices.push(["Retire","retire"]);
  for (const [label, action] of choices) {
    button(label, action, () => confirmAction(label, action, {action, account: row.account, revision: row.revision}));
  }
}
function requestView(row) {
  field("Target",row.target);
  field("Requesting account",row.account);
  field("Request ID",row.id);
  field("Expires",new Date(row.expires * 1000).toLocaleString());
  field("Status",row.status);
  if (row.status === "expired") {
    line.textContent = row.authorization === "approved"
      ? "This approval has expired."
      : "This request expired without a decision. Ask for a new request.";
  } else if (row.status === "pending" || row.status === "approved") {
    const remaining = row.expires * 1000 - Date.now();
    if (remaining > 0 && remaining < 2**31) {
      expiryTimer = setTimeout(() => load(),remaining + 500);
    }
  }
  const choices = row.status === "pending" ? [["Approve","approved"],["Deny","denied"]] :
    row.status === "approved" ? [["Revoke","revoked"]] : [];
  for (const [label, decision] of choices) {
    button(label, decision, () => confirmAction(label, decision, {decision}));
  }
}
let expiryTimer;
async function fetchState(url, payload) {
  // Easy Auth checks browser Origin and Referer on cookie-authenticated writes.
  // Restrict requests to this origin and omit the review path and ID from Referer.
  const options = {cache:"no-store",mode:"same-origin",redirect:"error",credentials:"same-origin"};
  if (payload) Object.assign(options, {
    method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload),
    referrerPolicy:"strict-origin"
  });
  const response = await fetch(url, options);
  if (!response.ok) {
    const err = new Error();
    err.status = response.status;
    err.handled = response.headers.get("X-KVPP-Result") === "handled";
    throw err;
  }
  return response.json();
}
function explain(error, saving) {
  const step = saving ? "Submission" : "Loading";
  const status = error.status;
  if (status === 401) return "Your reviewer session expired. Sign in again.";
  if (status === 403) return step + (error.handled
    ? " refused by KVPP (HTTP 403). Check the reviewer account and site address."
    : " refused before KVPP confirmed receipt (HTTP 403). Check the lab network and reviewer sign-in.");
  if (status === 409) return "This record changed or expired. Refresh to see the current status.";
  if (status === 404) return "This record was not found. Check the request link.";
  if (status) return step + " failed (HTTP " + status + "). Refresh to check the current status.";
  return saving ? "No confirmation received. Refresh to check the decision before trying again."
    : "Could not load the current status. Check your connection and refresh.";
}
async function load(payload) {
  clearTimeout(expiryTimer);
  actions.replaceChildren();
  line.textContent = payload ? "Saving…" : "Checking current state…";
  if (!inventory && !/^[a-f0-9]{32}$/.test(id)) {
    line.textContent = "Incomplete request link. Open the request from the Paseo inbox.";
    return;
  }
  const url = inventory ? "/v1/catalog" : "/v1/requests/" + id;
  let saved = false;
  try {
    let item;
    if (payload) {
      item = await fetchState(inventory ? url : url + "/decision",payload);
      if (!inventory && (item.id !== id || item.authorization !== payload.decision)) throw new Error();
      saved = true;
    }
    // The decision response is the committed receipt. A catalog update needs a fresh key check.
    if (!payload || inventory) item = await fetchState(url);
    details.replaceChildren();
    line.textContent = saved ? (inventory ? "Catalog update confirmed." : "Decision saved.") : "";
    if (inventory) catalogView(item);
    else requestView(item);
  } catch (error) {
    details.replaceChildren();
    line.textContent = (saved ? "Update saved. " : "") + explain(error, Boolean(payload && !saved));
    if (error.status === 401 || error.status === 403) {
      button("Sign in again","login",() => {
        const target = inventory ? "/v1/review?view=catalog" : "/v1/review?id=" + id;
        location.assign("/.auth/login/aad?post_login_redirect_uri=" + encodeURIComponent(target));
      });
    }
  }
  button("Refresh", "refresh", () => load());
}
load();
