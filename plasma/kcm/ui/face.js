// The face sheet's logic (#323, ADR-0027 point 3): whether the sheet shows, which buttons it
// offers, and the words for how the last action ended. The page records a face only after the
// person typed their PIN, which goes to the Agent over the PIN socket, never on the bus; it starts
// no program (not howdy). There is no camera picture: Howdy shows none (ADR-0015).
.pragma library

// Whether the person has a face model, from faceJson; null when the Agent cannot say (no face
// helper, or Howdy is not installed), and the sheet is then hidden.
function hasFace(faceJson) {
    try { var f = JSON.parse(faceJson); return f ? !!f.has : null; } catch (e) { return null; }
}

// Whether an action is running, so that no second one starts.
function busy(faceResult) {
    return faceResult === "recording" || faceResult === "testing" || faceResult === "deleting";
}

// What the sheet says about the person's face before any action.
function stateText(faceJson) {
    var has = hasFace(faceJson);
    if (has === null) return "";
    return has ? "Your face is set up. You can sign in by looking at the camera."
               : "Your face is not set up. Type your PIN and press Record; then look straight at the camera until it is done.";
}

// The words for faceResult: what is happening, or how the last action ended.
function resultText(faceResult) {
    switch (faceResult) {
    case "": return "";
    case "recording": return "Look straight at the camera…";
    case "testing": return "Look at the camera…";
    case "deleting": return "Deleting…";
    case "recorded": return "Done. Your face is recorded. Press Test to check that it is recognised.";
    case "recognised": return "Recognised. Your face works.";
    case "deleted": return "Your face is deleted. Sign-in with the face is off until you record it again.";
    case "failure: no-face": return "No face was seen, or more than one. Sit in front of the camera alone and try again.";
    case "failure: too-dark": return "The camera saw only dark pictures. Check that its infrared light works, then try again.";
    case "failure: not-recognised": return "Not recognised.";
    case "failure: not-infrared": return "Your camera is not an infrared camera, and your policy lets only an infrared camera sign you in. Set Howdy up with the infrared camera, or ask your administrator. Nothing was changed.";
    case "locked-out": case "failure: locked-out": return "The PIN is locked after too many wrong tries. Try again later.";
    case "Unavailable": case "NoAnswer": return "Linux Hello could not reach the camera or Howdy. Nothing was changed.";
    case "Refused": case "InvalidArgument": return "Linux Hello refused that. Set a PIN first; nothing was changed.";
    case "Denied": return "Linux Hello refused that.";
    default: return "That did not work (" + faceResult + ").";
    }
}

// The words for a wrong PIN while recording: the Agent says not-recognised for the PIN then.
function recordingResultText(faceResult) {
    if (faceResult === "failure: not-recognised") return "The PIN is not right. No face was recorded.";
    return resultText(faceResult);
}
