// The status section's words: each condition of GetStatus in the page's own words, chosen by its
// code. The Agent's sentences name linuxhello-ctl, a command the page never runs, so they are not
// shown (#454). An unknown code is shown as a generic line with its severity.
.pragma library

// The words for a code; `detail` is what follows ":" in codes such as "pin-expires-soon:5".
function words(code, detail) {
    switch (code) {
    case "tpm-cleared": return "The TPM no longer holds the key your PIN opens. Your PIN cannot be used until your Linux Hello enrolment is reset.";
    case "policy-pin-only": return "Sign-in with the face or a finger is off, because a policy file could not be loaded. The PIN still works.";
    case "context-unsatisfiable": return "Linux Hello cannot sign you in to " + (detail || "one place") + " with the methods the policy allows there.";
    case "pin-lock-damaged": return "The record of wrong PINs is damaged, so the PIN is refused until an administrator repairs it.";
    case "pin-locked": return "The PIN is locked after too many wrong tries" + (detail ? " for " + Math.ceil(Number(detail) / 60) + " more minutes" : "") + ".";
    case "tpm-dictionary-limit-low": return "The TPM allows only a few wrong PINs, so Linux Hello locks the PIN early to protect it.";
    case "pin-expires-soon": return "Your PIN expires " + (detail === "0" ? "today" : detail === "1" ? "tomorrow" : "in " + detail + " days") + ". Change it below.";
    case "pin-expired": return "Your PIN has expired. Change it below to use it again.";
    default: return "Linux Hello reports a condition it has no words for here: " + code + ".";
    }
}

// The rows to show for a statusJson text: [{severity, text}], the severe ones first. `null`, an
// empty list or text that is not JSON shows nothing.
function rows(statusJson) {
    var list;
    try { list = JSON.parse(statusJson); } catch (e) { return []; }
    if (!Array.isArray(list)) return [];
    var out = list.map(function (item) {
        var code = String(item[0]);
        var at = code.indexOf(":");
        return {
            severity: String(item[1]),
            text: at < 0 ? words(code, "") : words(code.slice(0, at), code.slice(at + 1)),
        };
    });
    var rank = { severe: 0, warning: 1 };
    out.sort(function (a, b) { return (rank[a.severity] ?? 2) - (rank[b.severity] ?? 2); });
    return out;
}
