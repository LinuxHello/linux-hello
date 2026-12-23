// Linux Hello's page in System Settings (settings proposal A, #322): whether Linux Hello runs, the
// conditions it reports, the PIN and starting over, the fingers and the face (#323), and where each method works. It reaches the Agent only through
// the Agent Link (AgentLink, AgentSettings) and starts no program.
//
// C4 component: `kcm` (workspace.dsl, container plasma)
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.kcmutils as KCM
import io.github.LinuxHello.AgentLink
import "pin.js" as Pin

KCM.SimpleKCM {
    id: page

    AgentLink {
        id: link
        Component.onCompleted: ping()
        onReachableChanged: if (reachable) settings.refresh()
    }
    AgentSettings { id: settings }

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        QQC2.Label {
            objectName: "agent-state"
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: link.reachable ? "Linux Hello is running." : "Linux Hello is not running. Sign-in with the face, a finger or the PIN is off; the account password still works."
        }
        StatusSection { Layout.fillWidth: true; statusJson: settings.statusJson; visible: link.reachable }
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: settings.error !== ""
            type: Kirigami.MessageType.Warning
            text: settings.error === "InvalidPolicy" ? "That change is not allowed by the policy; nothing was saved."
                : settings.error === "Denied" ? "Linux Hello refused that."
                : "Linux Hello could not do that (" + settings.error + ")."
        }
        Kirigami.Heading { text: "PIN"; level: 3; visible: link.reachable }
        PinSection { Layout.fillWidth: true; settings: settings; visible: link.reachable }
        // Also after a reset, when no PIN is set: it then says what is lost.
        ResetSection { Layout.fillWidth: true; settings: settings; visible: link.reachable && (pinSet || settings.resetResult === "reset") }
        // Only with a PIN: the Agent asks for it before it takes the password.
        Kirigami.Heading { text: "Passkeys you can copy"; level: 3; visible: passkeyFile.visible }
        PasskeyFileSection { id: passkeyFile; Layout.fillWidth: true; settings: settings; visible: link.reachable && Pin.isSet(settings.pinJson) === true }
        Kirigami.Heading { text: "Fingers"; level: 3; visible: link.reachable && fingers.visible }
        FingerprintSection { id: fingers; Layout.fillWidth: true; settings: settings; visible: link.reachable && enrolled !== null }
        Kirigami.Heading { text: "Face"; level: 3; visible: link.reachable && face.visible }
        FaceSection { id: face; Layout.fillWidth: true; settings: settings; visible: link.reachable && hasFace !== null }
        Kirigami.Heading { text: "Where each method works"; level: 3; visible: link.reachable }
        MethodsSection { Layout.fillWidth: true; settings: settings; visible: link.reachable }
    }
}
