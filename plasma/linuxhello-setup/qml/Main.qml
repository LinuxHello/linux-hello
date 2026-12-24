// The setup wizard's window, as linuxhello-setup loads it: Setup.qml, wired to the Linux Hello Agent
// through the Agent Link plugin (ADR-0028, amendment of 2026-12-24). In a first run it stays hidden
// until the Agent said that the person has no PIN, and ends without a window when they have one or when
// the Agent does not answer. Part of the setup wizard (C4 component wizard).
import QtQuick
import QtQuick.Window
import io.github.LinuxHello.AgentLink
import "pin.js" as Pin
import "setup.js" as Steps

Window {
    id: window
    property bool firstRun: false
    readonly property string offer: Steps.offer(link.reachable, Pin.isSet(agentSettings.pinJson))
    // Once open it stays open: the person has a PIN as soon as they set one here.
    property bool opened: !firstRun
    // How long a first run waits for the Agent, which may start after the session; the tests shorten it.
    property int patience: 20000

    visible: opened && !keeper.away
    title: "Set up Linux Hello"
    width: 560
    height: 480
    minimumWidth: 480
    minimumHeight: 420
    color: "#1d2433"

    // The tests put their own functions here. 3: nothing was shown (NOT_SHOWN in main.rs).
    property var quit: function () { Qt.quit(); }
    property var leave: function () { Qt.exit(3); }

    onOfferChanged: {
        if (opened) return;
        if (offer === "yes") opened = true;
        else if (offer === "no") leave();
    }

    // At a first login the desktop is still starting, and takes the keyboard when it is ready.
    KeepsKeyboard { id: keeper; window: window; open: window.opened; settle: window.firstRun ? 20000 : 5000 }
    property alias comebacks: keeper.comebacks // for the tests

    AgentLink {
        id: link
        Component.onCompleted: ping()
        onReachableChanged: if (reachable) agentSettings.refresh()
    }
    AgentSettings { id: agentSettings }
    Timer { interval: 1000; repeat: true; running: !link.reachable; onTriggered: link.ping() }
    Timer { interval: window.patience; running: !window.opened; onTriggered: window.leave() }

    Setup {
        anchors.fill: parent
        focus: true
        settings: agentSettings
        reachable: link.reachable
        onFinished: window.quit()
    }
}
