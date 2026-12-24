// Gives a window that takes a PIN the keyboard back when another window took it just after it opened:
// Chromium's own box after the passkey window (#735), the starting desktop after the setup wizard (#745).
// The PIN would otherwise go to that program. A window cannot ask for the keyboard on Wayland, but one
// that opens gets it, so the window hides for a moment and opens again (ADR-0034, amendment of
// 2026-12-24). The window binds its `visible` to `!away`. Shared by linuxhello-prompt and linuxhello-setup.
import QtQuick

Item {
    id: keeper
    // The window, and whether it is meant to be open.
    required property var window
    required property bool open

    // Hidden for a moment, to open again.
    property bool away: false
    // Only for a short time and a few times, so that a person who goes to another window later may stay
    // there, and two windows never fight for the keyboard.
    property int comebacks: 0
    readonly property int most: 3
    property int settle: 5000 // milliseconds; the tests make it short
    readonly property bool lost: window.visible && !window.active

    onLostChanged: {
        if (!lost) back.stop();
        else if (opening.running && comebacks < most) back.start();
    }

    Timer { id: opening; interval: keeper.settle; running: keeper.open }
    // Not at once: the window that took the place is still being drawn, and a window that has just
    // opened is not active yet.
    Timer {
        id: back
        interval: 100
        onTriggered: {
            keeper.comebacks++;
            keeper.away = true;
            again.start();
        }
    }
    Timer { id: again; interval: 50; onTriggered: keeper.away = false }
}
