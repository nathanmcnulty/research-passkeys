"use strict";
const id = location.pathname.split("/").pop();
const enroll = id === "enroll";
const actions = document.getElementById("actions");
const statusLine = document.getElementById("status");
async function api(path, data) {
  const res = await fetch("/v1/" + path, data ? {
    method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(data)
  } : {});
  if (!res.ok) throw Error("Request unavailable");
  return res.json();
}
async function confirmChoice(decision) {
  actions.replaceChildren();
  const subject = enroll ? "enroll" : id + ":" + decision;
  try {
    const options = await api("begin", {subject});
    const credential = enroll
      ? await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)})
      : await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)});
    const result = await api("finish", {subject, credential: credential.toJSON()});
    statusLine.textContent = "Recorded · " + result.status;
  } catch {
    statusLine.textContent = "Confirmation incomplete. Refresh to check current status.";
  }
}
async function load() {
  const details = document.getElementById("details");
  const item = enroll ? null : await api("review/" + id);
  details.textContent = enroll ? "Register this device for KVPP approvals" :
    [item.target, item.account, item.node, item.id, item.status, new Date(item.expires * 1000).toLocaleString()].join(" · ");
  const choices = enroll ? [["Register", "enroll"]] : item.status === "pending"
    ? [["Approve", "approved"], ["Deny", "denied"]] : item.status === "approved" ? [["Revoke", "revoked"]] : [];
  for (const [text, result] of choices) {
    const button = document.createElement("button");
    button.textContent = text;
    button.onclick = () => confirmChoice(result);
    actions.append(button);
  }
}
load().catch(() => { document.getElementById("details").textContent = "Unavailable or expired."; });
