// The passkey prompt's window, as linuxhello-prompt loads it: Prompt.qml, wired to the Linux Hello
// Agent through the Agent Link plugin (ADR-0034). On opening it asks the Agent which request it
// must show, and appears when the answer is there. It closes when nothing waits; closing it is a refusal. When the request ends in
// another way, the Agent stops the program. Part of the Prompt UI (C4 component promptUi).
import QtQuick
import QtQuick.Window
import io.github.LinuxHello.AgentLink

Window {
    id: window
    // Only when it is known what to show: the compositor keeps the size a window opens with, so one
    // that opened empty would cut off a long website name.
    visible: prompt.open
    title: "Linux Hello"
    width: prompt.implicitWidth
    height: prompt.implicitHeight
    minimumWidth: 440
    minimumHeight: prompt.implicitHeight
    color: "#1d2433"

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
