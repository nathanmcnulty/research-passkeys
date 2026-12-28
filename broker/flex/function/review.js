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
  const choices = row.status === "pending" ? [["Approve","approved"],["Deny","denied"]] :
    row.status === "approved" ? [["Revoke","revoked"]] : [];
  for (const [label, decision] of choices) {
    button(label, decision, () => confirmAction(label, decision, {decision}));
  }
}
async function load(payload) {
  actions.replaceChildren();
  line.textContent = "Checking current state…";
  try {
    if (!inventory && !/^[a-f0-9]{32}$/.test(id)) throw Error();
    const url = inventory ? "/v1/catalog" : "/v1/requests/" + id;
    if (payload) {
      const update = await fetch(inventory ? url : url + "/decision", {
        method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)
      });
      if (!update.ok) throw Error();
    }
    const response = await fetch(url,{cache:"no-store"});
    if (!response.ok) throw Error();
    const item = await response.json();
    details.replaceChildren();
    line.textContent = "";
    if (inventory) catalogView(item);
    else requestView(item);
  } catch {
    details.replaceChildren();
    line.textContent = "Unable to confirm current state. Check the reviewer sign-in and reload before trying again.";
  }
  button("Refresh", "refresh", () => load());
}
load();
