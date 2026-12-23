// The passkey file section's logic: when it shows, the checks made before the Agent is asked, and the
// words for how a set-up ended (#704). No PIN and no password is ever written to a log.
.pragma library

// The longest password, in bytes: the most the TPM keeps (ADR-0035).
var LONGEST = 128;

// Whether the person has a passkey file, from passkeyFileJson; null when it is not known.
function exists(fileJson) {
    try { var f = JSON.parse(fileJson); return f ? !!f.exists : null; } catch (e) { return null; }
}

// How many bytes the text takes as UTF-8, which is how it reaches the Agent: each %XX of the encoded
// form is one byte. Qt's Array.from splits an emoji in two, so characters are not counted here.
function bytes(text) {
    return encodeURIComponent(text).replace(/%../g, "x").length;
}

// Why the password cannot be sent, or "" when it can. A new file's password is typed twice, because a
// typing mistake would lock the person out of the file.
function problem(password, again, fileJson) {
    if (bytes(password) > LONGEST) return "The password is too long: it may have at most " + LONGEST + " bytes. An accented letter counts as two.";
    if (exists(fileJson) !== true && password !== again) return "The two passwords are not the same.";
    return "";
}

// What the section says about the file before anything is typed.
function introduction(fileJson) {
    var what = "Some passkeys can be copied to another computer. Linux Hello keeps them in a file of their own, which the password manager KeePassXC can open too. ";
    var next = exists(fileJson) === true
        ? "You have such a file. Type its password once, and your computer's TPM keeps it for Linux Hello."
        : "Choose a password for the file and keep it somewhere safe: without it nobody can open the file, not even with your PIN.";
    return what + next + " Linux Hello uses it for the websites that your policy sends to KeePassXC.";
}

// The words for passkeyFileResult: how the last set-up ended.
function resultText(result) {
    if (result === "") return "";
    if (result === "running") return "Setting up the file…";
    if (result === "ready") return "Done. Linux Hello can open the file with your PIN.";
    if (result.indexOf("failure: not-recognised") === 0) return "The PIN is not right. Nothing was changed.";
    if (result.indexOf("locked") === 0) return "The PIN is locked after too many wrong tries. Try again later.";
    if (result === "failure: timeout" || result === "NoAnswer" || result === "Unavailable") return "Linux Hello did not answer. Nothing was changed.";
    if (result.indexOf("failure") === 0) return "The file was not set up. Your PIN was right, so either the password does not open the file, the file holds something besides passkeys, or the program that opens it did not run.";
    return "The file was not set up (" + result + ").";
}
