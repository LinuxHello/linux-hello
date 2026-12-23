// "I forgot my PIN" (#323, ADR-0003, ADR-0027 point 5): what the reset deletes and keeps, said
// before it starts, and how it ended. The account password is asked by polkit's own dialog; the
// page never sees it.
//
// The websites whose passkeys are lost come from the Agent as names (ADR-0027, amendment of
// 2026-12-22): `["bank.example", …]`, or `null` when it cannot say.
.pragma library

// What the person reads before the reset starts.
function warning() {
    return "Starting over deletes your PIN and every passkey kept in this computer's TPM: websites and apps that use them will no longer recognise this computer. Your fingers, your face and your settings stay, but they only work again once you set a new PIN. You will be asked for your account password.";
}

// The last sentence of every list: a passkey can exist that the Agent has no record of.
var unlisted = "There may be others: a website that does not ask for its passkey to be remembered is not listed.";

// `lead` and the names of websitesJson, one on each line. A list that could not be read is never
// shown as an empty one.
function websites(lead, websitesJson) {
    var list;
    try { list = JSON.parse(websitesJson); } catch (e) { list = null; }
    if (!Array.isArray(list)) return "Linux Hello cannot say which websites have a passkey here.";
    if (list.length === 0) return "Linux Hello has no website on its list. " + unlisted;
    return lead + "\n" + list.map(function (name) { return "• " + name; }).join("\n") + "\n" + unlisted;
}

// Before the reset: what it takes away.
function before(websitesJson) {
    return websites("You will need another way to sign in to these websites:", websitesJson);
}

// After the reset: where to make a new passkey. `websitesJson` is the list from before it.
function after(resetResult, websitesJson) {
    if (resetResult !== "reset") return "";
    return websites("Your passkeys for these websites are gone. Sign in another way and make a new one:", websitesJson);
}

// When the TPM was cleared, the passkeys are lost already, before any reset. Empty otherwise.
function cleared(statusJson, websitesJson) {
    var list;
    try { list = JSON.parse(statusJson); } catch (e) { return ""; }
    if (!Array.isArray(list) || !list.some(function (item) { return item[0] === "tpm-cleared"; })) return "";
    return websites("The TPM was cleared, so your passkeys for these websites no longer work:", websitesJson);
}

// The words for resetResult.
function resultText(resetResult) {
    switch (resetResult) {
    case "": return "";
    case "resetting": return "Waiting for your account password…";
    case "reset": return "Done. Set a new PIN above.";
    case "cancelled: ": return "Not started over: the password dialog was closed. Nothing was changed.";
    case "failure: not-recognised": return "Not started over: the account password was not right. Nothing was changed.";
    case "Unavailable": case "NoAnswer": return "Linux Hello did not answer. Nothing was changed.";
    default: return "Not started over (" + resetResult + ").";
    }
}
