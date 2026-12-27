"use strict";
const id = new URLSearchParams(location.search).get("id");
const details = document.getElementById("details");
const actions = document.getElementById("actions");
const line = document.getElementById("status");
async function show(decision) {
  actions.replaceChildren();
  try {
    if (!/^[a-f0-9]{32}$/.test(id)) throw Error();
    const url = "/v1/requests/" + id;
    const response = await fetch(decision ? url + "/decision" : url,
      decision ? { method: "POST", headers: {"Content-Type":"application/json"}, body:JSON.stringify({decision}) } : {});
    if (!response.ok) throw Error();
    const item = await response.json();
    details.textContent = [item.target, item.account, item.id, item.status, new Date(item.expires*1000).toLocaleString()].join(" · ");
    const choices = item.status === "pending" ? [["Approve","approved"],["Deny","denied"]] :
      item.status === "approved" ? [["Revoke","revoked"]] : [];
    for (const [text, next] of choices) {
      const button = document.createElement("button");
      button.textContent = text;
      button.onclick = () => show(next);
      actions.append(button);
    }
  } catch { line.textContent = "Request unavailable. Check your reviewer account and refresh."; }
}
show();
