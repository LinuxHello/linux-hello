// What the setup wizard decides, apart from its window so that tests can check it: which steps there are,
// what the way on is called, and whether a first run has something to offer (#745). The words for the
// PIN, the fingers and the face are the settings page's own (pin.js, fingers.js, face.js).
.pragma library

// The steps in order. The PIN comes first, because it is the root of trust (UX8). A finger and the face
// are there only where the Agent can reach a reader or Howdy; `fingers` and `face` are null otherwise.
function steps(fingers, face) {
    var list = ["welcome", "pin"];
    if (fingers !== null) list.push("finger");
    if (face !== null) list.push("face");
    list.push("done");
    return list;
}

// The step after `step`.
function after(step, list) {
    return list[Math.min(list.indexOf(step) + 1, list.length - 1)];
}

// What the button that goes on says. "Skip" where the person leaves something out.
function onward(step, fingers, face) {
    if (step === "done") return "Done";
    if (step === "finger" && fingers !== null && fingers.length === 0) return "Skip";
    if (step === "face" && face === false) return "Skip";
    return "Next";
}

// Whether the person may go on: past the PIN only with one, and never while something is recorded.
function mayGoOn(step, hasPin, busy) {
    return !busy && (step !== "pin" || hasPin === true);
}

// Whether a first run opens the window: "yes" for a person who has no PIN, "no" for one who has, "wait"
// while that is not known.
function offer(reachable, hasPin) {
    if (!reachable || hasPin === null) return "wait";
    return hasPin ? "no" : "yes";
}
