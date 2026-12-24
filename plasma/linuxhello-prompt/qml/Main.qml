// The passkey prompt's window, as linuxhello-prompt loads it: Prompt.qml, wired to the Linux Hello
// Agent through the Agent Link plugin (ADR-0034). On opening it asks the Agent which request it
// must show, and appears when the answer is there. It closes when nothing waits; closing it is a refusal. When the request ends in
// another way, the Agent stops the program. Part of the Prompt UI (C4 component promptUi).
//
// The window must have the keyboard, or the PIN goes to another program: Chromium opens a box of its
// own just after this window, and the desktop gives that box the keyboard (#735). A window cannot ask
// for it on Wayland, but one that opens gets it, so this one hides for a moment and opens again
// (ADR-0034, amendment of 2026-12-24).
import QtQuick
import QtQuick.Window
import io.github.LinuxHello.AgentLink

Window {
    id: window
    // Only when it is known what to show: the compositor keeps the size a window opens with, so one
    // that opened empty would cut off a long website name.
    visible: prompt.open && !away
    title: "Linux Hello"
    width: prompt.implicitWidth
    height: prompt.implicitHeight
    minimumWidth: 440
    minimumHeight: prompt.implicitHeight
    color: "#1d2433"

    // Hidden for a moment, to open again.
    property bool away: false
    // Only for a short time and a few times, so that a person who goes to another window later may stay
    // there, and two windows never fight for the keyboard.
    property int comebacks: 0
    readonly property int most: 3
    readonly property bool lost: visible && !active

    onLostChanged: {
        if (!lost) back.stop();
        else if (opening.running && comebacks < most) back.start();
    }

    property int settle: 5000 // milliseconds; the tests make it short
    Timer { id: opening; interval: window.settle; running: prompt.open }
    // Not at once: the window that took the place is still being drawn, and a window that has just
    // opened is not active yet.
    Timer {
        id: back
        interval: 100
        onTriggered: {
            window.comebacks++;
            window.away = true;
            again.start();
        }
    }
    Timer { id: again; interval: 50; onTriggered: window.away = false }

    // The tests put their own function here.
    property var quit: function () { Qt.quit(); }

    PasskeyRequest { id: waitingRequest }

    // A refusal must reach the Agent before the program ends, so the window stays until then.
    onClosing: function (close) {
        close.accepted = !prompt.open;
        prompt.refuse();
    }

    Prompt {
        id: prompt
        anchors.fill: parent
        focus: true
        request: waitingRequest
        onFinished: window.quit()
        Component.onCompleted: waitingRequest.load()
    }
}
