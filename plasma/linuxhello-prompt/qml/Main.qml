// The passkey prompt's window, as linuxhello-prompt loads it: Prompt.qml, wired to the Linux Hello
// Agent through the Agent Link plugin (ADR-0034). On opening it asks the Agent which request it
// must show, and appears when the answer is there. It closes when nothing waits; closing it is a refusal. When the request ends in
// another way, the Agent stops the program. Part of the Prompt UI (C4 component promptUi).
//
// The window must have the keyboard, or the PIN goes to another program: Chromium opens a box of its
// own just after this window, and the desktop gives that box the keyboard (#735). KeepsKeyboard.qml
// gets it back.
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

    KeepsKeyboard { id: keeper; window: window; open: prompt.open }
    // For the tests.
    property alias away: keeper.away
    property alias settle: keeper.settle
    property alias comebacks: keeper.comebacks
    readonly property int most: keeper.most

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
