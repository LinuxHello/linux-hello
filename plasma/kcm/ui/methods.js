// The table of where each method works (#456), from the policy in force (GetEffectivePolicy): for
// each context, which of the PIN, the fingerprint and the face it allows, and whether the
// administrator manages it (a padlock; the page never changes it). A change writes only the
// person's own layer; the Agent refuses anything the defaults or the administrator do not allow,
// and the page only shows that.
.pragma library

var CONTEXTS = ["login", "unlock", "sudo", "session"];
var METHODS = ["pin", "fingerprint", "face"];

// The methods of each context in the policy text ("context.unlock.methods = [\"pin\", \"face\"]").
function effectiveMethods(toml) {
    var out = {};
    String(toml).split("\n").forEach(function (line) {
        var m = /^context\.([a-z]+)\.methods = \[(.*)\]\s*$/.exec(line);
        if (m) out[m[1]] = (m[2].match(/"([^"]*)"/g) || []).map(function (q) { return q.slice(1, -1); });
    });
    return out;
}

// The table for policyJson: [{context, managed, methods: {pin, fingerprint, face}}].
function table(policyJson) {
    var p;
    try { p = JSON.parse(policyJson); } catch (e) { return []; }
    if (!p) return [];
    var methods = effectiveMethods(p.toml);
    var managed = p.managed || [];
    return CONTEXTS.filter(function (c) { return methods[c] !== undefined; }).map(function (c) {
        var row = { context: c, managed: managed.indexOf("context." + c + ".methods") >= 0, methods: {} };
        METHODS.forEach(function (m) { row.methods[m] = methods[c].indexOf(m) >= 0; });
        return row;
    });
}

// The person's layer `text` with the methods of `context` set to `list`, every other line kept.
function withMethods(text, context, list) {
    var line = "methods = [" + list.map(function (m) { return "\"" + m + "\""; }).join(", ") + "]";
    var lines = String(text).split("\n");
    var header = "[context." + context + "]";
    var at = lines.findIndex(function (l) { return l.trim() === header; });
    if (at < 0) {
        var base = String(text).replace(/\n*$/, "");
        return (base ? base + "\n\n" : "") + header + "\n" + line + "\n";
    }
    for (var i = at + 1; i < lines.length && !/^\s*\[/.test(lines[i]); i++) {
        if (/^\s*methods\s*=/.test(lines[i])) { lines[i] = line; return lines.join("\n"); }
    }
    lines.splice(at + 1, 0, line);
    return lines.join("\n");
}

// The new layer text for turning `method` on or off in `context`, or "" when the cell is managed.
function toggled(userPolicy, policyJson, context, method, on) {
    var row = table(policyJson).filter(function (r) { return r.context === context; })[0];
    if (!row || row.managed) return "";
    var list = METHODS.filter(function (m) { return m === method ? on : row.methods[m]; });
    return withMethods(userPolicy, context, list);
}

// The words for policyResult: how the last save of the person's own layer ended.
function saveResultText(policyResult) {
    if (policyResult === "") return "";
    if (policyResult === "saving") return "Saving…";
    if (policyResult === "saved") return "Saved.";
    if (policyResult.indexOf("failure: not-recognised") === 0) return "The PIN is not right. Nothing was changed.";
    if (policyResult.indexOf("locked") === 0) return "The PIN is locked after too many wrong tries. Try again later. Nothing was changed.";
    if (policyResult.indexOf("cancelled") === 0) return "Nothing was changed.";
    if (policyResult === "Unavailable" || policyResult === "NoAnswer") return "Linux Hello did not answer. Nothing was changed.";
    if (policyResult === "InvalidPolicy") return "That change is not allowed by the policy; nothing was saved.";
    if (policyResult === "InvalidArgument") return "Set a PIN first: changing where each method works needs your PIN.";
    if (policyResult.indexOf("failure") === 0) return "Linux Hello did not save that change: it would leave a way of signing in with no method, or your administrator does not allow it.";
    return "The change was not saved (" + policyResult + ").";
}
