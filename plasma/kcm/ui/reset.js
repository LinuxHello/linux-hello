// "I forgot my PIN" (#323, ADR-0003, ADR-0027 point 5): what the reset deletes and keeps, said
// before it starts, and how it ended. The account password is asked by polkit's own dialog; the
// page never sees it.
.pragma library

// What the person reads before the reset starts.
function warning() {
    return "Starting over deletes your PIN and every passkey kept in this computer's TPM: websites and apps that use them will no longer recognise this computer. Your fingers, your face and your settings stay, but they only work again once you set a new PIN. You will be asked for your account password.";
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
