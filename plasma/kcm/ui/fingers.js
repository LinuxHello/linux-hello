// The finger section's logic (#323, ADR-0027 point 2): the fingers in words, which ones can still
// be added, the words for each step of a recording, and how an action ended. A finger is recorded
// only after the person typed their PIN, which goes to the Agent over the PIN socket, never on the
// bus; the page starts no program (not fprintd-enroll).
.pragma library

// fprintd's ten finger names, in its order.
var FINGERS = ["left-thumb", "left-index-finger", "left-middle-finger", "left-ring-finger",
               "left-little-finger", "right-thumb", "right-index-finger", "right-middle-finger",
               "right-ring-finger", "right-little-finger"];

// A finger name in words: "right-index-finger" is "Right index finger".
function fingerWords(name) {
    var words = String(name).replace(/-/g, " ");
    return words.charAt(0).toUpperCase() + words.slice(1);
}

// The enrolled fingers from fingersJson; null when the Agent cannot say (no reader or no fprintd),
// and the section is then hidden.
function enrolled(fingersJson) {
    try { var f = JSON.parse(fingersJson); return Array.isArray(f) ? f : null; } catch (e) { return null; }
}

// The fingers that can still be added, in fprintd's order.
function addable(fingersJson) {
    var done = enrolled(fingersJson) || [];
    return FINGERS.filter(function (f) { return done.indexOf(f) < 0; });
}

// Whether an action is running, so that no second one starts.
function busy(fingerResult) {
    return fingerResult === "recording" || fingerResult === "deleting";
}

// The words for the last step of a recording, from fingerProgress.
function stepText(fingerProgress) {
    var p;
    try { p = JSON.parse(fingerProgress); } catch (e) { return ""; }
    if (!p) return "";
    var count = p.done > 0 ? " (" + p.done + (p.needed > 0 ? " of " + p.needed : "") + " done)" : "";
    switch (p.step) {
    case "waiting": return "Touch the sensor" + count + ".";
    case "passed": return "Good" + count + ".";
    case "retry": return "That did not read well. Touch the sensor again" + count + ".";
    case "too-short": return "Too short. Touch the sensor a little longer" + count + ".";
    case "not-centred": return "Put your finger in the middle of the sensor" + count + ".";
    case "lift": return "Lift your finger and touch again" + count + ".";
    default: return "";
    }
}

// The words for fingerResult: what is happening, or how the last action ended.
function resultText(fingerResult) {
    switch (fingerResult) {
    case "": return "";
    case "recording": return "Recording…";
    case "deleting": return "Deleting…";
    case "recorded": return "Done. The finger is recorded.";
    case "deleted": return "The finger is deleted.";
    case "failure: not-recognised": return "The PIN is not right. No finger was recorded.";
    case "failure: duplicate": return "That finger is already recorded, for you or for someone else.";
    case "failure: storage-full": return "The sensor has no room for another finger.";
    case "failure: device-gone": return "The fingerprint sensor went away. Nothing was recorded.";
    case "locked-out": case "failure: locked-out": return "The PIN is locked after too many wrong tries. Try again later.";
    case "Unavailable": case "NoAnswer": return "Linux Hello could not reach the fingerprint sensor. Nothing was changed.";
    case "Refused": case "InvalidArgument": return "Linux Hello refused that. Set a PIN first; nothing was changed.";
    default: return "That did not work (" + fingerResult + ").";
    }
}
