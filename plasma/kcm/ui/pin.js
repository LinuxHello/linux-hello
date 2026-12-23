// The PIN section's logic: the rules in words, the checks made before the Agent is asked, and the
// words for how a change ended (#455). The checks are the same as linuxhello-ctl's, so a PIN refused
// here would be refused by the Agent too. No PIN is ever written to a log.
.pragma library

function kindWords(kind) {
    switch (kind) {
    case "digits": return "a digit";
    case "lowercase": return "a lower-case letter";
    case "uppercase": return "an upper-case letter";
    case "special": return "a character that is not a letter or a digit";
    default: return kind;
    }
}

function hasKind(text, kind) {
    switch (kind) {
    case "digits": return /[0-9]/.test(text);
    case "lowercase": return text !== text.toUpperCase();
    case "uppercase": return text !== text.toLowerCase();
    case "special": return /[^\p{L}\p{N}]/u.test(text);
    default: return false;
    }
}

// The rules in one sentence, from rulesJson; empty when they are not known.
function rulesSentence(rulesJson) {
    var r;
    try { r = JSON.parse(rulesJson); } catch (e) { return ""; }
    if (!r) return "";
    var s = "A PIN has " + r.min + " to " + r.max + " characters";
    (r.required || []).forEach(function (k) { s += ", with at least " + kindWords(k); });
    (r.disallowed || []).forEach(function (k) { s += ", and no " + kindWords(k).replace(/^an? /, ""); });
    return s + ".";
}

// Why the new PIN cannot be sent, or "" when it can: the two entries differ, or a rule is broken.
function problem(newPin, again, rulesJson) {
    if (newPin !== again) return "The two new PINs are not the same.";
    var r;
    try { r = JSON.parse(rulesJson); } catch (e) { r = null; }
    if (!r) return "";
    // Characters as the Agent counts them; Qt's Array.from would split an emoji in two.
    var length = [...newPin].length;
    if (length < r.min) return "The new PIN is too short: it needs at least " + r.min + " characters.";
    if (length > r.max) return "The new PIN is too long: it may have at most " + r.max + " characters.";
    for (var i = 0; i < (r.required || []).length; i++)
        if (!hasKind(newPin, r.required[i])) return "The new PIN needs " + kindWords(r.required[i]) + ".";
    for (var j = 0; j < (r.disallowed || []).length; j++)
        if (hasKind(newPin, r.disallowed[j])) return "The new PIN may not have " + kindWords(r.disallowed[j]) + ".";
    return "";
}

// Whether the person has a PIN, from pinJson; null when it is not known.
function isSet(pinJson) {
    try { var p = JSON.parse(pinJson); return p ? !!p.set : null; } catch (e) { return null; }
}

// The words for pinResult: how the last set or change ended.
function resultText(pinResult) {
    if (pinResult === "" ) return "";
    if (pinResult === "running") return "Checking…";
    if (pinResult === "success") return "Done. Your PIN is saved.";
    if (pinResult.indexOf("failure: not-recognised") === 0) return "The current PIN is not right. Nothing was changed.";
    if (pinResult.indexOf("locked") === 0 || pinResult.indexOf("failure: locked") === 0) return "The PIN is locked after too many wrong tries. Try again later.";
    if (pinResult === "Unavailable" || pinResult === "NoAnswer") return "Linux Hello did not answer. Nothing was changed.";
    if (pinResult === "Refused" || pinResult === "InvalidArgument") return "Linux Hello refused the PIN. Nothing was changed.";
    return "The PIN was not changed (" + pinResult + ").";
}
